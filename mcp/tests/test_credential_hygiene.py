"""A key with stray white space, and what a failure may say about itself.

Security review, 2027-01-01. A key saved with a line break after it (the usual
result of ``echo "$KEY" > file`` or a pasted secret) was handed to the HTTP
library unchanged. The library refused the header and quoted the whole value in
its message, and the fan-out put that message in the tool result, the server
log and the prefetch artifact. Both artifact scanners looked for the value as it
stood in the environment, line break included, so neither saw it.

Three independent repairs, each tested here:

* both credential providers hand out the value without the white space around
  it, and refuse one that still holds a character that cannot be sent;
* a failure's reason carries only words this package wrote (``safe_reason``);
* the scanners also look for each value without the white space around it.
"""

from __future__ import annotations

import logging

import httpx
import pytest

from threat_intel_mcp.adapters import base
from threat_intel_mcp.adapters.base import AccountLimitError, UpstreamFormatError
from threat_intel_mcp.fanout import FeedSource, fan_out
from threat_intel_mcp.resilience import CircuitBreaker
from threat_intel_mcp.vault.base import CredentialError, CredentialNotFoundError
from threat_intel_mcp.vault.env import EnvCredentialProvider
from threat_intel_mcp.vault.hashicorp import VaultCredentialProvider
from threat_intel_mcp.vulns import VulnFeedSource, fan_out_vulns

# Written in pieces so that this file holds nothing shaped like a credential. The secret scan
# reads test files too, and a fake key it reports is a real failure of the pull request.
_FAKE_KEY = "SECRET" + "KEY123456"
_GQL_TOKEN = "gql-token-" + "SECRET-1234"
_WS_TOKEN = "ws-token-" + "SECRET-1234"
_BEGIN = "-----BEGIN " + "PRIVATE KEY-----"
_END = "-----END " + "PRIVATE KEY-----"

_KEY = "FAKEKEY0123456789abcdef"


def safe_reason(exc):
    from threat_intel_mcp import audit

    return audit.safe_reason(exc)


# ─── The providers ───────────────────────────────────────────────────────────


@pytest.mark.parametrize("stored", [_KEY + "\n", _KEY + "\r\n", "  " + _KEY + " ", "\t" + _KEY])
def test_the_env_provider_strips_white_space_around_a_key(monkeypatch, stored):
    monkeypatch.setenv("ABUSEIPDB_API_KEY", stored)

    assert EnvCredentialProvider().get("abuseipdb", "api_key") == _KEY


@pytest.mark.parametrize(
    ("stored", "says"),
    [
        ("FAKE\nKEY0123", "line break"),
        ("FAKE\r\nKEY0123", "line break"),
        ("FAKE\u2028KEY0123", "line break"),
        ("FAKE\x1bKEY0123", "control character"),
        ("FAKE\u200bKEY01", "invisible"),
        ("FAKE\u200dKEY01", "invisible"),
        ("FAKE\ufeffKEY01", "invisible"),
        ("FAKE\u202eKEY01", "invisible"),
        # A byte of the environment that is not UTF-8, as Python hands it over.
        ("FAKE\udcffKEY01", "bytes that are not text"),
    ],
    ids=["lf", "crlf", "line-separator", "escape", "zero-width-space", "joiner", "byte-order-mark", "bidi",
         "undecodable-byte"],
)
def test_the_env_provider_refuses_a_key_with_an_unsendable_character(monkeypatch, stored, says):
    monkeypatch.setenv("ABUSEIPDB_API_KEY", stored)

    with pytest.raises(CredentialError) as excinfo:
        EnvCredentialProvider().get("abuseipdb", "api_key")

    # A provider failure, not "absent": an optional-key feed must not quietly
    # carry on without its key.
    assert not isinstance(excinfo.value, CredentialNotFoundError)
    message = str(excinfo.value)
    assert "ABUSEIPDB_API_KEY" in message
    assert "FAKE" not in message and "KEY0" not in message
    # The message says what is wrong with this value, not with some other one.
    assert says in message


def test_a_nul_inside_a_key_is_refused():
    # Through the function: an environment variable cannot hold one, a Vault value can.
    from threat_intel_mcp.vault.base import clean_credential

    with pytest.raises(CredentialError, match="control character"):
        clean_credential("FAKE\x00KEY0123", "'secret/data/feed/api_key'")


@pytest.mark.parametrize(
    "stored",
    ["pa\tss-FAKE0123", "caf\u00e9\u00a0mot de passe", "\u5bc6\u7801\u3000\u77ed\u8bed", "API-Key abc def"],
    ids=["tab", "no-break-space", "ideographic-space", "plain-space"],
)
def test_a_password_keeps_a_tab_or_an_uncommon_space(monkeypatch, stored):
    """REGRESSION: ``isprintable()`` is False for a tab, a no-break space and an
    ideographic space, so a password holding one was refused as unsendable. A
    password sent as HTTP Basic, or in a form, is any text at all."""
    monkeypatch.setenv("FEED_PASSWORD", stored)

    assert EnvCredentialProvider().get("feed", "password") == stored


def _vault(mocker, value):
    client = mocker.patch("threat_intel_mcp.vault.hashicorp.hvac.Client").return_value
    client.is_authenticated.return_value = True
    client.auth.approle.login.return_value = {"auth": {"client_token": "tok"}}
    client.secrets.kv.v2.read_secret_version.return_value = {"data": {"data": {"api_key": value}}}
    return VaultCredentialProvider(
        vault_addr="https://vault.example.com:8200", role_id="role-id", secret_id="secret-id"
    )


def test_the_vault_provider_strips_white_space_around_a_key(mocker):
    assert _vault(mocker, _KEY + "\r\n").get("qfeeds", "api_key") == _KEY


def test_the_vault_provider_refuses_a_key_with_an_unsendable_character(mocker):
    with pytest.raises(CredentialError) as excinfo:
        _vault(mocker, "FAKE\nKEY0123").get("qfeeds", "api_key")

    assert not isinstance(excinfo.value, CredentialNotFoundError)
    message = str(excinfo.value)
    assert "secret/data/qfeeds/api_key" in message
    assert "FAKE" not in message and "KEY0" not in message


@pytest.mark.parametrize("stored", ["", "  ", "\n"])
def test_an_empty_vault_value_is_absent(mocker, stored):
    with pytest.raises(CredentialNotFoundError):
        _vault(mocker, stored).get("qfeeds", "api_key")


# ─── What a failure may say ──────────────────────────────────────────────────


def _status_error(status=401):
    request = httpx.Request("GET", "https://api.shodan.io/shodan/host/search?key=" + _FAKE_KEY + "&query=x")
    response = httpx.Response(status, request=request)
    return httpx.HTTPStatusError(
        f"Client error '{status} Unauthorized' for url '{request.url}'",
        request=request,
        response=response,
    )


def test_a_status_error_is_reduced_to_its_number():
    assert safe_reason(_status_error(401)) == "HTTPStatusError: HTTP 401"


def test_a_message_from_outside_this_package_is_not_repeated():
    # What the HTTP library says of a header value it refuses.
    exc = httpx.LocalProtocolError(f"Illegal header value b'{_KEY}\\n'")

    assert safe_reason(exc) == "LocalProtocolError"
    assert safe_reason(ValueError(f"invalid literal for int() with base 10: '{_KEY}'")) == "ValueError"
    assert safe_reason(RuntimeError("anything a stub or a library wrote")) == "RuntimeError"


@pytest.mark.parametrize(
    "make",
    [
        lambda: UpstreamFormatError("Feed answered with a body that is not JSON"),
        lambda: base.UpstreamError("Feed request failed"),
        lambda: AccountLimitError("Feed returned HTTP 429"),
        lambda: CredentialError("Vault AppRole authentication failed."),
        lambda: CredentialNotFoundError("Credential not found. Expected environment variable 'X_API_KEY'"),
    ],
)
def test_this_packages_own_words_are_kept(make):
    exc = make()

    assert safe_reason(exc) == f"{type(exc).__name__}: {exc}"


def test_a_status_error_of_this_package_carries_no_address():
    exc = base.UpstreamStatusError("Shodan", 503)

    assert exc.status_code == 503
    assert safe_reason(exc) == "UpstreamStatusError: Shodan answered HTTP 503"


def test_a_kept_message_is_one_bounded_line_without_hidden_characters():
    exc = UpstreamFormatError("first line\n::error::forged\u202e\u200b " + "x" * 5000)

    reason = safe_reason(exc)

    assert "\n" not in reason and "\r" not in reason
    assert "\u202e" not in reason and "\u200b" not in reason
    assert len(reason) <= 560


def test_a_kept_message_still_has_its_credentials_removed():
    exc = UpstreamFormatError("request to https://x.test/?api_key=" + _FAKE_KEY + " failed")

    assert _FAKE_KEY not in safe_reason(exc)


class _Raises:
    def __init__(self, name, exc):
        self.name, self.tier, self._exc = name, 3, exc

    async def fetch(self, *, time_range, feed_types=None):
        raise self._exc


async def _no_sleep(_):
    pass


_RETRY = {"retries": 0, "jitter": False, "sleep": _no_sleep}


@pytest.mark.asyncio
@pytest.mark.parametrize("path", ["iocs", "vulns"])
async def test_a_refused_header_value_reaches_neither_the_result_nor_the_log(path, caplog):
    """The proof from the review: the key came back in ``sources_degraded``."""
    exc = httpx.LocalProtocolError(f"Illegal header value b'{_KEY}\\n'")
    adapter = _Raises("AbuseIPDB", exc)
    with caplog.at_level(logging.WARNING):
        if path == "iocs":
            source = FeedSource(adapter, 3, "AbuseIPDB", CircuitBreaker("AbuseIPDB"), (CredentialError,))
            result = await fan_out([source], retry_kwargs=_RETRY)
        else:
            source = VulnFeedSource(adapter, 1, "AbuseIPDB", CircuitBreaker("AbuseIPDB"), (CredentialError,))
            result = await fan_out_vulns([source], retry_kwargs=_RETRY)

    assert _KEY not in repr(result)
    assert _KEY not in caplog.text
    assert result["sources_degraded"][0]["error"] == "LocalProtocolError"


@pytest.mark.asyncio
@pytest.mark.parametrize("path", ["iocs", "vulns"])
async def test_a_config_error_from_outside_this_package_is_not_repeated_either(path):
    """The non-retryable branch builds its reason the same way."""
    adapter = _Raises("AbuseIPDB", ValueError(f"invalid literal for int() with base 10: '{_KEY}'"))
    if path == "iocs":
        source = FeedSource(adapter, 3, "AbuseIPDB", CircuitBreaker("AbuseIPDB"), (ValueError,))
        result = await fan_out([source], retry_kwargs=_RETRY)
    else:
        source = VulnFeedSource(adapter, 1, "AbuseIPDB", CircuitBreaker("AbuseIPDB"), (ValueError,))
        result = await fan_out_vulns([source], retry_kwargs=_RETRY)

    assert result["sources_degraded"][0]["error"] == "ValueError"


# ─── The scanners ────────────────────────────────────────────────────────────


@pytest.mark.parametrize("stored", [_KEY + "\n", _KEY + "\r\n", " " + _KEY])
def test_the_prefetch_scanner_finds_a_key_stored_with_white_space(monkeypatch, stored):
    from scripts import prefetch_feeds

    monkeypatch.setenv("ABUSEIPDB_API_KEY", stored)

    with pytest.raises(SystemExit) as excinfo:
        prefetch_feeds.assert_no_credentials('{"error": "Illegal header value b\'' + _KEY + "\\\\n'\"}")

    assert "ABUSEIPDB_API_KEY" in str(excinfo.value)
    assert _KEY not in str(excinfo.value)


@pytest.mark.parametrize("stored", [_KEY + "\n", _KEY + "\r\n", " " + _KEY])
def test_the_daily_scanner_finds_a_key_stored_with_white_space(monkeypatch, stored):
    from pathlib import Path

    monkeypatch.syspath_prepend(str(Path(__file__).resolve().parents[1] / "scripts"))
    import prefetch_daily_feeds as producer

    monkeypatch.setattr(producer.prefetch_feeds, "_credential_values", lambda: {"TEST_API_KEY": stored})

    with pytest.raises(ValueError, match="Credential detected"):
        producer.encode({"error": f"Illegal header value b'{_KEY}\\n'"})


# ─── The two feeds whose key rides in the address ────────────────────────────


class _Key:
    def get(self, adapter_name, key):
        return _FAKE_KEY


@pytest.mark.asyncio
@pytest.mark.parametrize("status", [401, 503])
async def test_shodan_never_raises_an_error_that_names_its_address(httpx_mock, status):
    from threat_intel_mcp.adapters.shodan import ShodanAdapter

    httpx_mock.add_response(status_code=status)

    with pytest.raises(base.UpstreamStatusError) as excinfo:
        await ShodanAdapter(_Key()).fetch()

    assert excinfo.value.status_code == status
    assert _FAKE_KEY not in str(excinfo.value) and "key=" not in str(excinfo.value)
    assert _FAKE_KEY not in repr(excinfo.value)


@pytest.mark.asyncio
async def test_shodan_hides_the_address_of_a_request_that_never_got_an_answer(httpx_mock):
    from threat_intel_mcp.adapters.shodan import ShodanAdapter

    httpx_mock.add_exception(
        httpx.ConnectError("failed for https://api.shodan.io/shodan/host/search?key=" + _FAKE_KEY)
    )

    with pytest.raises(base.UpstreamError) as excinfo:
        await ShodanAdapter(_Key()).fetch()

    assert _FAKE_KEY not in str(excinfo.value)
    assert "ConnectError" in str(excinfo.value)
    # Nothing chained for a traceback to print.
    assert excinfo.value.__cause__ is None and excinfo.value.__suppress_context__


@pytest.mark.asyncio
async def test_pulsedive_never_raises_an_error_that_names_its_address(httpx_mock):
    from threat_intel_mcp.adapters.pulsedive import PulsediveAdapter

    httpx_mock.add_response(status_code=500)

    with pytest.raises(base.UpstreamStatusError) as excinfo:
        await PulsediveAdapter(_Key()).fetch()

    assert excinfo.value.status_code == 500
    assert _FAKE_KEY not in str(excinfo.value) and "key=" not in str(excinfo.value)


@pytest.mark.asyncio
async def test_pulsedive_keeps_its_account_limit_error(httpx_mock):
    from threat_intel_mcp.adapters.pulsedive import PulsediveAdapter

    httpx_mock.add_response(status_code=429)

    with pytest.raises(AccountLimitError):
        await PulsediveAdapter(_Key()).fetch()


@pytest.mark.asyncio
async def test_pulsedive_hides_the_address_of_a_request_that_never_got_an_answer(httpx_mock):
    from threat_intel_mcp.adapters.pulsedive import PulsediveAdapter

    httpx_mock.add_exception(httpx.ReadTimeout("timed out reading ?key=" + _FAKE_KEY))

    with pytest.raises(base.UpstreamError) as excinfo:
        await PulsediveAdapter(_Key()).fetch()

    assert _FAKE_KEY not in str(excinfo.value)
    assert "ReadTimeout" in str(excinfo.value)


def test_the_prefetch_virustotal_line_prints_no_exception_text(monkeypatch, capsys):
    import asyncio

    from scripts import prefetch_feeds

    class Broken:
        def __init__(self, credentials):
            pass

        async def enrich(self, values, *, indicator_type):
            raise RuntimeError(f"Illegal header value b'{_KEY}\\n'")

    monkeypatch.setattr(prefetch_feeds, "VirusTotalAdapter", Broken)
    monkeypatch.setattr(prefetch_feeds, "credential_provider_from_env", lambda: None)

    iocs = {"iocs": [{"type": "IPv4", "value": "203.0.113.1", "confidence": "High"}]}
    result = asyncio.run(prefetch_feeds._enrich_with_virustotal(iocs, 5))

    captured = capsys.readouterr()
    assert _KEY not in captured.err and _KEY not in captured.out
    assert "RuntimeError" in captured.err
    assert _KEY not in repr(result)


# ─── Credential bundles and what a log line may show of them ─────────────────


_PEM_KEY = _BEGIN + "\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSj\nAgEAAoIBAQC7\n" + _END


def _bundles():
    from threat_intel_mcp.vault import protocols

    return [
        protocols.GraphQLCredentials(endpoint="https://intel.example.test/graphql", token=_GQL_TOKEN),
        protocols.WebSocketCredentials(url="wss://intel.example.test/stream", token=_WS_TOKEN),
        protocols.MQTTCredentials(host="broker.example.test", username="alice",
                                  password="correct horse battery SECRET staple"),
        protocols.GRPCCredentials(target="intel.example.test:443", client_cert="-----BEGIN CERTIFICATE-----\nAAAA\n"
                                  "-----END CERTIFICATE-----", client_key=_PEM_KEY),
    ]


@pytest.mark.parametrize("index", range(4), ids=["graphql", "websocket", "mqtt", "grpc"])
def test_a_credential_bundle_does_not_print_its_secret(index):
    """REGRESSION: the dataclass default repr printed every field. A bundle in
    an f-string, a log call or an assertion message was the secret in the clear,
    and for two of the four the redaction then missed part of it."""
    bundle = _bundles()[index]

    shown = f"{bundle!r} {bundle}"

    assert "SECRET" not in shown and "MIIEvQIB" not in shown
    # What says which bundle it is stays.
    assert "example.test" in shown


def test_the_bundles_still_hold_their_secrets():
    graphql, websocket, mqtt, grpc = _bundles()

    assert graphql.token == _GQL_TOKEN and websocket.token == _WS_TOKEN
    assert mqtt.password.endswith("staple") and grpc.client_key == _PEM_KEY


@pytest.mark.parametrize(
    ("line", "must_not_show"),
    [
        ("MQTT(password='correct horse battery staple', tls=True)", ["horse", "battery", "staple"]),
        ('connect(token="abc def ghi", retry=3)', ["abc", "def", "ghi"]),
        (f"GRPC(client_key='{_PEM_KEY}', use_tls=True)", ["MIIEvQIB", "AgEAAoIB"]),
        (f"GRPC(client_key={_PEM_KEY!r}, use_tls=True)", ["MIIEvQIB", "AgEAAoIB"]),
    ],
    ids=["single-quoted", "double-quoted", "pem-in-a-pair", "pem-repr"],
)
def test_redaction_takes_the_whole_of_a_quoted_value(line, must_not_show):
    """REGRESSION: a value was read up to its first space, so
    ``password='correct horse battery staple'`` kept three of its four words;
    and ``key=`` bit the BEGIN marker off a key block, after which the block
    pattern no longer matched and the body of the key stayed in the line."""
    from threat_intel_mcp import audit

    out = audit.redact_url(line)

    assert not [word for word in must_not_show if word in out], out
    assert "tls=True" in out or "retry=3" in out, "what follows the value is kept"


# ─── Key material that is written on several lines ───────────────────────────


def test_a_pem_block_keeps_its_line_breaks(monkeypatch):
    """The providers refuse a line break inside a value, because a key with one
    cannot be sent. A certificate or key block is the exception: it is several
    lines by definition, and ``vault/protocols.py`` reads mTLS material through
    the same providers."""
    monkeypatch.setenv("FEED_CLIENT_KEY", "\n" + _PEM_KEY + "\n")

    assert EnvCredentialProvider().get("feed", "client_key") == _PEM_KEY


_CERT_BEGIN = "-----BEGIN " + "CERTIFICATE-----"
_CERT_END = "-----END " + "CERTIFICATE-----"
_CERT = _CERT_BEGIN + "\nMIIDdzCCAl+gAwIBAgIEAgAAuTANBgkqhkiG9w0BAQUFADBa\nMQswCQYD\n" + _CERT_END
_RSA_BEGIN = "-----BEGIN RSA " + "PRIVATE KEY-----"
_RSA_END = "-----END RSA " + "PRIVATE KEY-----"


@pytest.mark.parametrize(
    "stored",
    [
        # An encrypted key as openssl wrote them for decades: two header lines and a blank one.
        _RSA_BEGIN + "\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-256-CBC,0123456789ABCDEF0123456789ABCDEF\n\n"
        "MIIEvQIBADANBgkqhkiG9w0BAQEFAASC\n" + _RSA_END,
        # A CA bundle names each certificate in a comment line.
        "# ISRG Root X1\n" + _CERT + "\n# Another CA\n" + _CERT,
        # What `openssl s_client` and `openssl x509 -text` print before the block.
        "subject=CN = client\nissuer=CN = ca\n" + _CERT,
        # `openssl pkcs12` output: attribute lines, one of them indented.
        "Bag Attributes\n    friendlyName: client\n\tlocalKeyID: 01 02\n" + _PEM_KEY,
        _CERT.replace("\n", " \n", 1),
        _CERT.replace("\n", "\r\n"),
        _CERT + "\n\n" + _CERT,
    ],
    ids=["proc-type", "comment-lines", "subject-preamble", "bag-attributes", "trailing-space", "crlf", "chain"],
)
def test_pem_material_as_the_tools_write_it_is_kept(mocker, stored):
    """REGRESSION: only a value that was nothing but bare blocks kept its line
    breaks, so each of these, all of them valid and common, was refused, with
    the advice to save a PEM block "as one line"."""
    assert _vault(mocker, stored + "\n").get("feed", "api_key") == stored


@pytest.mark.parametrize(
    "stored",
    [_BEGIN + "\nMIIE\x00\n" + _END, _BEGIN + "\nMIIE\u200b\n" + _END, _BEGIN + "\nMIIE\x1b[0m\n" + _END],
    ids=["nul", "zero-width", "escape"],
)
def test_pem_material_is_still_held_to_printable_text(mocker, stored):
    """The mock stores under ``api_key``. This test used to ask for
    ``client_key``, got not-found every time, and so passed whatever the check
    did."""
    with pytest.raises(CredentialError) as excinfo:
        _vault(mocker, stored).get("feed", "api_key")

    assert not isinstance(excinfo.value, CredentialNotFoundError), "the value was found, and refused"
    message = str(excinfo.value)
    assert "secret/data/feed/api_key" in message and "MIIE" not in message
    # Accurate for this case: PEM material is several lines, so no "one line".
    assert "PEM" in message and "one line" not in message


@pytest.mark.parametrize(
    "stored",
    ['{\n  "type": "service_account",\n  "id": "x"\n}', "first line\nsecond line"],
    ids=["json-blob", "two-lines"],
)
def test_a_value_of_several_lines_that_is_not_pem_is_refused(mocker, stored):
    with pytest.raises(CredentialError) as excinfo:
        _vault(mocker, stored).get("feed", "api_key")

    assert not isinstance(excinfo.value, CredentialNotFoundError)
    assert "line break" in str(excinfo.value) and "one line" in str(excinfo.value)


# ─── A key that cannot ride in a header ──────────────────────────────────────
#
# A key pasted with a curly quote or an ellipsis is visible text, so the
# providers hand it out. The HTTP library then refuses it as a header value with
# UnicodeEncodeError, which is a ValueError: the tool raised CallerError and told
# the caller that "'ascii' codec can't encode character" was their mistake.

_CURLY = "\u201c" + _KEY + "\u201d"
_ELLIPSIS = _KEY + "\u2026"
# The feeds whose key is a request header. The others send it as HTTP Basic or
# in the address, where any text can go.
_KEY_IN_A_HEADER = {
    "AbuseIPDB", "AlienVault OTX", "GreyNoise", "ANY.RUN", "ThreatFox", "URLhaus",
    "Feodo Tracker", "NVD", "VulnCheck KEV",
}


class _Reached(Exception):
    """A request was about to be sent: the credential got past the adapter."""


class _Pasted:
    def __init__(self, value):
        self.value = value

    def get(self, adapter_name, key):
        return self.value


def _registered():
    from threat_intel_mcp import server

    return server._FEED_SOURCES + server._VULN_SOURCES


@pytest.mark.asyncio
@pytest.mark.parametrize("source", _registered(), ids=lambda s: s.name)
@pytest.mark.parametrize("pasted", [_CURLY, _ELLIPSIS], ids=["curly-quotes", "ellipsis"])
async def test_a_key_that_cannot_ride_in_a_header_is_a_credential_error(source, pasted, monkeypatch):
    import inspect

    sent = []

    async def reached(self, request, **kwargs):
        sent.append(request)
        raise _Reached

    monkeypatch.setattr(base.CappedAsyncClient, "send", reached)
    kind = type(source.adapter)
    adapter = kind(_Pasted(pasted)) if inspect.signature(kind).parameters else kind()

    with pytest.raises(Exception) as excinfo:  # noqa: B017, PT011 - which one is asserted below
        await adapter.fetch(time_range="7d")

    # Never the HTTP library's UnicodeEncodeError, which is a ValueError.
    assert not isinstance(excinfo.value, ValueError)
    if source.name in _KEY_IN_A_HEADER:
        assert isinstance(excinfo.value, CredentialError)
        assert not isinstance(excinfo.value, CredentialNotFoundError), "an optional key must not be dropped"
        assert not sent, "nothing is asked with a key that cannot be sent"
        message = str(excinfo.value)
        # The setting, by both of its names, and nothing of the value.
        assert "environment variable" in message and "_KEY)" in message
        assert _KEY not in message and "\u201c" not in message and "\u2026" not in message
    else:
        # Basic auth and the address take any text: the request went out.
        assert sent


@pytest.mark.asyncio
async def test_the_tools_report_such_a_key_as_unverified_and_blame_nobody(monkeypatch):
    """The proof from the review, through the tools a client calls."""
    from threat_intel_mcp import server

    monkeypatch.setenv("ABUSEIPDB_API_KEY", _CURLY)
    monkeypatch.setenv("VIRUSTOTAL_API_KEY", _ELLIPSIS)

    feed = await server.abuseipdb_fetch_blocklist()
    lookup = await server.virustotal_enrich_iocs(["203.0.113.7"])
    [abuseipdb] = [s for s in server._FEED_SOURCES if s.name == "AbuseIPDB"]
    source = FeedSource(abuseipdb.adapter, 3, "AbuseIPDB", CircuitBreaker("AbuseIPDB"), server._CONFIG_ERRORS)
    row = (await fan_out([source], retry_kwargs=_RETRY))["sources_degraded"][0]

    assert feed["coverage_ledger_entry"]["status"] == "unverified" and "ABUSEIPDB_API_KEY" in feed["error"]
    assert lookup["record_count"] == 0 and "VIRUSTOTAL_API_KEY" in lookup["error"]
    assert row["error"].startswith(
        "CredentialUnusableError: The credential abuseipdb/api_key (environment variable ABUSEIPDB_API_KEY)"
    )
    assert _KEY not in repr((feed, lookup, row))


_NOT_SET = {
    "abuseipdb_fetch_blocklist": "AbuseIPDB credential not configured. Set ABUSEIPDB_API_KEY.",
    "otx_fetch_iocs": "OTX credentials not configured. Set OTX_API_KEY environment variable.",
    "greynoise_fetch_iocs": "GreyNoise credential not configured. Set GREYNOISE_API_KEY.",
    "anyrun_fetch_iocs": "ANY.RUN credential not configured. Set ANYRUN_API_KEY.",
    "vulncheck_fetch_cves": "VulnCheck credential not configured. Set VULNCHECK_API_KEY.",
    "threatfox_fetch_iocs": "ABUSECH_AUTH_KEY missing or credential provider unavailable",
}


@pytest.mark.asyncio
@pytest.mark.parametrize("tool", sorted(_NOT_SET))
async def test_a_tool_tells_a_key_that_is_not_set_from_one_it_cannot_use(tool, monkeypatch):
    """Every credential failure used to read "not configured. Set X", which
    sent the operator to set a key that was set. A key that is absent still
    reads that way; one that is there and cannot be sent is described by its
    own error, which names the setting and says what is wrong with it."""
    from threat_intel_mcp import server

    class _Absent:
        def get(self, adapter_name, key):
            raise CredentialNotFoundError("Credential not found.")

    for source in _registered():
        if getattr(source.adapter, "_credentials", None) is not None:
            monkeypatch.setattr(source.adapter, "_credentials", _Absent())
    absent = await getattr(server, tool)()
    for source in _registered():
        if getattr(source.adapter, "_credentials", None) is not None:
            monkeypatch.setattr(source.adapter, "_credentials", _Pasted(_CURLY))
    unusable = await getattr(server, tool)()

    assert absent["error"] == _NOT_SET[tool]
    assert unusable["error"].startswith("The credential ") and "(environment variable " in unusable["error"]
    assert "holds a character that an HTTP header cannot carry" in unusable["error"]
    assert _KEY not in unusable["error"]
    assert absent["coverage_ledger_entry"]["status"] == unusable["coverage_ledger_entry"]["status"] == "unverified"


@pytest.mark.asyncio
async def test_a_provider_that_failed_reads_as_it_did(monkeypatch):
    """Non-vacuity for the test above: only a key that is there and unusable is
    described by its own error. A store that could not be read still names the
    setting to look at, which ``tests/test_server_enrichment_degrade.py`` holds
    the tools to."""
    from threat_intel_mcp import server

    class _Down:
        def get(self, adapter_name, key):
            raise CredentialError("Failed to read secret 'secret/data/shodan' from Vault.")

    monkeypatch.setattr(server._shodan, "_credentials", _Down())

    assert (await server.shodan_fetch_iocs())["error"] == "Shodan credential not configured. Set SHODAN_API_KEY."


def test_a_header_value_is_plain_ascii_with_white_space_only_inside():
    from threat_intel_mcp.vault.base import header_credential, header_value_problem

    for good in (_KEY, "API-Key " + _KEY, "a\tb", "x"):
        assert header_value_problem(good) is None
        assert header_credential(good, "feed", "api_key") == good
    for bad in (_CURLY, _ELLIPSIS, "caf\u00e9" + _KEY, " " + _KEY, _KEY + "\n", "a\x00b", _PEM_KEY):
        assert header_value_problem(bad) is not None
        with pytest.raises(CredentialError) as excinfo:
            header_credential(bad, "feed", "api_key")
        assert "feed/api_key" in str(excinfo.value) and "FEED_API_KEY" in str(excinfo.value)
        assert _KEY not in str(excinfo.value)
    # A block of several lines is told what is wrong with it, not that it is "not ASCII".
    assert "line break" in header_value_problem(_PEM_KEY)


def test_a_value_that_is_not_there_is_not_called_unsendable():
    """An absent key is the provider's to report (it raises not-found before
    this check is reached). A stand-in that answers with nothing must not be
    told its nothing holds a character a header cannot carry."""
    from threat_intel_mcp.vault.base import header_credential

    assert header_credential("", "nvd", "api_key") == ""
    assert header_credential(None, "nvd", "api_key") is None


@pytest.mark.asyncio
@pytest.mark.parametrize("name", ["NVD", "Feodo Tracker"])
async def test_a_feed_whose_key_is_optional_tells_no_key_from_a_key_it_cannot_send(name, httpx_mock):
    """No key: the feed is asked without one. A key that cannot be sent: the
    feed is not asked at all, and the failure is the credential's."""
    [source] = [s for s in _registered() if s.name == name]

    class Absent:
        def get(self, adapter_name, key):
            raise CredentialNotFoundError("Credential not found.")

    with pytest.raises(CredentialError) as excinfo:
        await type(source.adapter)(_Pasted(_CURLY)).fetch()
    assert not isinstance(excinfo.value, CredentialNotFoundError)
    assert httpx_mock.get_requests() == []

    httpx_mock.add_response(status_code=503, is_reusable=True)
    with pytest.raises(Exception) as excinfo:
        await type(source.adapter)(Absent()).fetch()
    assert not isinstance(excinfo.value, CredentialError), "asked without a key, and the upstream's failure is what is raised"
    assert httpx_mock.get_requests()


def test_the_names_given_to_the_header_check_are_the_names_asked_of_the_provider():
    """An adapter writes the credential's name twice where it reads one for a
    header: once to the provider, in the call text that other checks read the
    adapters for, and once to the check, for its message. The message must name
    the setting that was read."""
    import re
    from pathlib import Path

    adapters = Path(base.__file__).parent
    calls = [
        (path.name, *names)
        for path in sorted(adapters.glob("*.py"))
        for names in re.findall(
            r'header_credential\(\s*self\._credentials\.get\("([a-z0-9_]+)",\s*"([a-z0-9_]+)"\),\s*"([a-z0-9_]+)",\s*"([a-z0-9_]+)"\)',
            path.read_text(encoding="utf-8"),
        )
    ]
    every_call = sum(path.read_text(encoding="utf-8").count("header_credential(") for path in adapters.glob("*.py"))

    assert len(calls) == every_call >= 12, "a call written another way is one this test does not read"
    assert [c for c in calls if (c[1], c[2]) != (c[3], c[4])] == []


def test_the_client_refuses_a_header_it_cannot_send_as_a_credential_error():
    """The last door, for an adapter that did not check its key itself."""
    from threat_intel_mcp.vault.base import CredentialUnusableError

    with pytest.raises(CredentialError) as excinfo:
        base.CappedAsyncClient(headers={"X-Api-Key": _ELLIPSIS})

    assert not isinstance(excinfo.value, ValueError)
    # The kind a tool shows as it is, in place of "not configured. Set X".
    assert type(excinfo.value) is CredentialUnusableError
    assert _KEY not in str(excinfo.value) and "\u2026" not in str(excinfo.value)
    assert excinfo.value.__cause__ is None and excinfo.value.__suppress_context__
