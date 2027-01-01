"""Fetch from an operator's own API, as its settings describe it.

:class:`CustomFeedAdapter` is an ordinary ``SourceAdapter``: it runs in the same
fan-out as the built-in feeds, behind its own circuit breaker, and its records go
through the same sanitising, schema check and de-duplication.
:class:`CustomLookup` asks about indicators the caller already holds, one request
each, and so joins no fan-out.

The rule for both is the one in ``adapters/base.py``: never report a confident
nothing. A mapping that fits no record is an error that says so, a mapping that
fits only some is reported as partial, and so is a fetch that a page limit, a
vendor's own limit or a failed later page cut short.

Text from the vendor stays out of error messages. They say which setting did not
fit, with counts, because a message is read by a model as readily as a record is.
"""

from __future__ import annotations

import asyncio
import copy
import csv
import io
import ipaddress
import json
import logging
import math
import re
import time
from datetime import datetime, timedelta, timezone
from typing import Any
from urllib.parse import quote, urljoin

import httpx

from ..adapters.base import (
    ACCEPT_ENCODING,
    AccountLimitError,
    ContentEncodingError,
    FetchResult,
    ResponseTooLargeError,
    UpstreamFormatError,
    capped_note,
    parse_time_range,
    read_capped,
    remember,
)
from ..audit import log_tool_call, register_secret
from ..indicator_values import valid_domain, valid_value
from ..netpolicy import egress_event_hooks
from ..sanitize import sanitize_ioc
from ..stix_patterns import extract_network_iocs
from ..vault.base import CredentialError, CredentialProvider, header_value_problem, unsendable
from ..vulns import VulnFetchResult, clean_cvss_version
from .config import CREDENTIAL_KEYS, credential_name, origin

logger = logging.getLogger(__name__)

DEFAULT_MAX_PAGES = 5
DEFAULT_CACHE_MINUTES = 60
DEFAULT_MAX_LOOKUPS = 25
MAX_RESPONSE_BYTES = 64 * 1024 * 1024
_MAX_CACHED_LOOKUPS = 5000
_MAX_TEXT = 512
_MAX_LIST = 32

_SKIP = object()  # the vendor's record was read, and the settings say to leave it out
_MISSING = object()
# The ways of signing in that put the stored key in a request header.
_KEY_IN_A_HEADER = ("bearer", "header")


class CustomFeedError(RuntimeError):
    """The API could not be reached or answered with an error. Retryable."""


# --- Reading a value out of a record ----------------------------------------


def lookup_path(record: Any, path: str) -> Any:
    """The value at a dotted ``path``, or ``_MISSING``.

    A key that itself holds a dot (a CSV column, usually) is tried whole before
    it is split, so nothing has to be escaped.
    """
    if path == ".":
        return record
    if isinstance(record, dict):
        if path in record:
            return record[path]
        for i, char in enumerate(path):
            if char == "." and path[:i] in record:
                found = lookup_path(record[path[:i]], path[i + 1 :])
                if found is not _MISSING:
                    return found
    elif isinstance(record, list):
        head, _, rest = path.partition(".")
        if re.fullmatch(r"[0-9]{1,6}", head) and int(head) < len(record):
            return lookup_path(record[int(head)], rest) if rest else record[int(head)]
    return _MISSING


def _number(value: Any) -> float | None:
    if isinstance(value, bool):
        return None
    try:
        number = float(value)
    except (TypeError, ValueError, OverflowError):
        return None
    return number if math.isfinite(number) else None


def _text(value: Any) -> str | None:
    """A scalar as text; None for an empty one, a list or an object."""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (str, int, float)):
        return str(value).strip() or None
    return None


def read_field(spec: Any, record: Any) -> Any:
    """One field of one record as its settings describe it.

    None when the vendor gives nothing usable, ``_SKIP`` when ``map`` says null.
    """
    if isinstance(spec, str):
        value = lookup_path(record, spec)
        return None if value is _MISSING else value
    if "always" in spec:
        return spec["always"]
    value = lookup_path(record, spec["path"])
    fallback = spec.get("otherwise")
    if value is _MISSING or value is None:
        return fallback
    if "map" in spec:
        words = {k.casefold(): v for k, v in spec["map"].items()}
        for item in value if isinstance(value, list) else [value]:
            word = _text(item)
            if word is not None and word.casefold() in words:
                mapped = words[word.casefold()]
                return _SKIP if mapped is None else mapped
        return fallback
    if "high" in spec:
        number = _number(value)
        if number is None:
            return fallback
        return "High" if number >= spec["high"] else "Medium" if number >= spec["medium"] else "Low"
    return value


def read_time(value: Any) -> str | None:
    """An ISO date or time, or a count of seconds or milliseconds, as RFC 3339."""
    # Eight digits are a date written without hyphens, not a count of seconds.
    compact = isinstance(value, str) and re.fullmatch(r"[0-9]{8}", value.strip())
    number = None if compact else _number(value)
    try:
        if number is not None:
            if number < 1e8:  # 1973; a smaller number is a year or a duration
                return None
            # 1e11 seconds is the year 5138, and 1e11 milliseconds is 1973.
            seconds = number / 1000 if number >= 1e11 else number
            return datetime.fromtimestamp(seconds, tz=timezone.utc).isoformat()
        if not isinstance(value, str):
            return None
        stamp = datetime.fromisoformat(value.strip())
    except (ValueError, OverflowError, OSError):
        return None
    return (stamp if stamp.tzinfo else stamp.replace(tzinfo=timezone.utc)).isoformat()


def _texts(value: Any) -> list[str]:
    items = value if isinstance(value, list) else [value]
    return [text for item in items if (text := _text(item)) is not None][:_MAX_LIST]


def network_type(value: str) -> str | None:
    """The indicator type ``value`` is written as, or None for anything else."""
    try:
        return "IPv4" if ipaddress.ip_address(value).version == 4 else "IPv6"
    except ValueError:
        pass
    for kind, looks_like in (("URL", "://" in value), ("CIDR_Range", "/" in value)):
        if looks_like:
            return kind if valid_value(kind, value) else None
    return "Domain" if valid_domain(value) else None


# --- One vendor record to ours ----------------------------------------------


def _to_iocs(cfg: dict[str, Any], record: Any) -> list[dict[str, Any]] | object | None:
    """The ioc_network records in one vendor record; None when it did not fit."""
    fields = cfg["fields"]
    fmt = cfg.get("format", "json")
    if fmt == "stix":
        if not isinstance(record, dict) or not isinstance(record.get("type"), str):
            return None
        if record["type"] != "indicator" or record.get("revoked") is True:
            return _SKIP
        pattern = record.get("pattern")
        pairs = extract_network_iocs(pattern) if isinstance(pattern, str) else []
        if not pairs:
            return _SKIP  # a file hash or an email address: read, and not ours to carry
        defaults = {"first_seen": "valid_from", "last_seen": "modified", "associated_threat": "name", "tags": "labels"}
        fields = {**defaults, **fields}
    else:
        value = _text(record if fmt == "lines" else read_field(fields["value"], record))
        kind = read_field(fields["type"], record) if "type" in fields else "auto"
        if kind is _SKIP:
            return _SKIP
        if value is None or not isinstance(kind, str):
            return None
        kind = network_type(value) if kind == "auto" else kind
        if kind is None:
            return None
        pairs = [(kind, value)]

    confidence = read_field(fields["confidence"], record)
    if confidence is _SKIP:
        return _SKIP
    if confidence not in ("High", "Medium", "Low"):
        return None

    shared: dict[str, Any] = {
        "confidence": confidence,
        "source": cfg["name"],
        "action": "alert",  # never "block" unless the operator says so
        "tags": [cfg["id"]],
    }
    for name in set(fields) - {"value", "type", "confidence"}:
        value = read_field(fields[name], record)
        if value is _SKIP:
            return _SKIP
        if name in ("first_seen", "last_seen"):
            value = read_time(value)
        elif name == "tags":
            shared["tags"] += [t for t in _texts(value) if t not in shared["tags"]]
            continue
        else:
            value = _text(value)
            if name in ("action", "tlp"):
                value = value and (value.lower() if name == "action" else value.upper())
                if value not in _ENUMS[name]:
                    value = None
            elif name == "mitre_technique" and not re.fullmatch(r"T[0-9]{4}(\.[0-9]{3})?", value or ""):
                value = None
        if value is not None:
            shared[name] = value

    out = [{"type": kind, "value": value, **shared} for kind, value in pairs]
    # The fan-out would drop an unusable value with a line in the log. Here it
    # counts against the mapping, so that the operator is told.
    good = [
        ioc for ioc in out
        if (clean := sanitize_ioc(ioc)) is not None and valid_value(clean["type"], clean["value"])
    ]
    return good or None


_ENUMS = {
    "action": {"block", "alert", "hunt"},
    "tlp": {"WHITE", "GREEN", "AMBER", "AMBER+STRICT", "RED"},
    "cvss_severity": {"NONE", "LOW", "MEDIUM", "HIGH", "CRITICAL"},
    "known_ransomware_use": {"Known", "Unknown"},
    "exploit_status": {"known_exploited", "unknown"},
}


def _to_cves(cfg: dict[str, Any], record: Any) -> list[dict[str, Any]] | object | None:
    """The CVE record in one vendor record; None when it did not fit."""
    fields = cfg["fields"]
    cve_id = read_field(fields["cve_id"], record)
    if cve_id is _SKIP:
        return _SKIP
    cve_id = (_text(cve_id) or "").upper()
    if not re.fullmatch(r"CVE-[0-9]{4}-[0-9]{4,}", cve_id):
        return None
    out: dict[str, Any] = {"cve_id": cve_id, "source": cfg["name"], "tags": [cfg["id"]]}
    for name in set(fields) - {"cve_id"}:
        value = read_field(fields[name], record)
        if value is _SKIP:
            return _SKIP
        if name == "tags":
            out["tags"] += [t for t in _texts(value) if t not in out["tags"]]
            continue
        if name == "cwes":
            value = _texts(value) or None
        elif name == "references":
            items = value if isinstance(value, list) else [value]
            urls = [i.get("url") if isinstance(i, dict) else i for i in items]
            value = [{"url": u} for u in urls if isinstance(u, str) and u.startswith(("https://", "http://"))] or None
        elif name in ("published", "last_modified", "date_added", "due_date"):
            value = read_time(value)
        elif name == "cvss_score":
            value = _number(value)
            if value is not None and not 0 <= value <= 10:
                value = None
        elif name == "cvss_version":
            value = clean_cvss_version(_text(value))
        else:
            value = _text(value)
            if name in ("tlp", "cvss_severity"):
                value = value and value.upper()
            if name in _ENUMS and value not in _ENUMS[name]:
                value = None
        if value is not None:
            out[name] = value
    return [out]


# --- Talking to the API -----------------------------------------------------


class _Api:
    """One operator-configured API: its sign-in, its allowed hosts, its errors."""

    def __init__(self, cfg: dict[str, Any], credentials: CredentialProvider) -> None:
        self.cfg = cfg
        self._credentials = credentials
        self._token: tuple[str, float] | None = None

    def secrets(self) -> dict[str, str]:
        """This feed's credentials, or ``CredentialError`` naming what is missing."""
        out = {}
        for key in CREDENTIAL_KEYS[self.cfg["auth"]["type"]]:
            value = self._credentials.get(credential_name(self.cfg["id"]), key)
            register_secret(value)
            if unsendable(value) is not None or value != value.strip():
                # Usually a line break pasted along with the key. The HTTP
                # library would refuse it with a message that quotes it. A tab
                # or a no-break space inside a password is the password.
                raise CredentialError(
                    f"{self.cfg['name']}: the stored {key} holds a line break, a control or "
                    "invisible character, or a space at one end"
                )
            if key == "api_key" and self.cfg["auth"]["type"] in _KEY_IN_A_HEADER and header_value_problem(value):
                # A curly quote or an ellipsis pasted along with the key. The
                # HTTP library refuses it with a ``ValueError`` of its own,
                # which a tool would show the caller as the caller's mistake.
                raise CredentialError(
                    f"{self.cfg['name']}: the stored {key} holds a character that an HTTP header "
                    "cannot carry, such as a curly quote, an ellipsis or an accented letter"
                )
            out[key] = value
        return out

    def client(self) -> httpx.AsyncClient:
        """A client that can reach this API's own host, and its token host, only.

        Redirects are not followed: the key would go with them.
        """
        urls = [self.cfg["url"], self.cfg["auth"].get("token_url", self.cfg["url"])]
        return httpx.AsyncClient(
            headers={
                "Accept": "application/json",
                "User-Agent": "threat-intel-mcp",
                # All that ``_read`` decodes; ``httpx`` may offer more on its own.
                "Accept-Encoding": ACCEPT_ENCODING,
            },
            timeout=httpx.Timeout(connect=10.0, read=60.0, write=10.0, pool=5.0),
            follow_redirects=False,
            # Host and port: an operator's API may listen on its own port, and
            # the key then goes to that port of that host and to no other.
            event_hooks=egress_event_hooks(*{origin(u)[1:] for u in urls}),
        )

    async def _read(self, client: httpx.AsyncClient, method: str, url: Any, **kwargs: Any) -> tuple[int, bytes]:
        """Send one request and read the answer, up to the size limit."""
        name = self.cfg["name"]
        try:
            async with client.stream(method, url, **kwargs) as resp:
                # Decoded in bounded steps, and one content coding at most: see
                # ``read_capped``. Its own messages are put in this feed's words.
                try:
                    return resp.status_code, await read_capped(resp, MAX_RESPONSE_BYTES)
                except ResponseTooLargeError:
                    raise CustomFeedError(
                        f"{name}: the answer is larger than {MAX_RESPONSE_BYTES // 1024 ** 2} MB; "
                        "ask for smaller pages"
                    ) from None
                except ContentEncodingError:
                    raise CustomFeedError(
                        f"{name}: the answer is compressed twice over, or in a way other than gzip "
                        "or deflate, and was not read"
                    ) from None
        except (httpx.HTTPError, httpx.InvalidURL, httpx.StreamError) as exc:
            # The type only: the message can quote the address, key and all.
            raise CustomFeedError(f"{name}: the request failed ({type(exc).__name__})") from None

    async def _bearer(self, client: httpx.AsyncClient, secrets: dict[str, str]) -> str:
        """An OAuth 2 access token, kept until shortly before it runs out."""
        if self._token and time.monotonic() < self._token[1]:
            # Registered again on each use: the list of known values is bounded
            # and keeps the ones used last, so a token in use is never dropped.
            register_secret(self._token[0])
            return self._token[0]
        auth, name = self.cfg["auth"], self.cfg["name"]
        form = {"grant_type": "client_credentials"}
        if "scope" in auth:
            form["scope"] = auth["scope"]
        kwargs: dict[str, Any] = {"data": form}
        if auth.get("send_as") == "basic":
            kwargs["auth"] = (secrets["client_id"], secrets["client_secret"])
        else:
            form |= secrets
        status, body = await self._read(client, "POST", auth["token_url"], **kwargs)
        # 400 is how the OAuth 2 standard reports a client it does not know.
        if status in (400, 401, 403):
            raise AccountLimitError(f"{name}: sign-in was refused (HTTP {status}); check the client id and secret")
        if not 200 <= status < 300:
            raise CustomFeedError(f"{name}: sign-in failed (HTTP {status})")
        try:
            answer = json.loads(body)
            token = answer["access_token"]
        except (ValueError, KeyError, TypeError, RecursionError):
            token = None
        if not isinstance(token, str) or not token.strip():
            raise CustomFeedError(f"{name}: sign-in answered without an access_token")
        if header_value_problem(token):
            # The token is the vendor's text and goes in a header. One that
            # cannot ride there would raise the HTTP library's own ValueError.
            raise CustomFeedError(f"{name}: sign-in answered with an access_token that cannot be sent in a header")
        register_secret(token)
        lifetime = _number(answer.get("expires_in")) or 300
        self._token = (token, time.monotonic() + max(0, lifetime - 60))
        return token

    async def send(
        self, client: httpx.AsyncClient, url: str, params: dict[str, Any], body: Any
    ) -> tuple[int, bytes]:
        """One signed request. A 2xx or 404 comes back; anything else raises."""
        cfg, auth, name = self.cfg, self.cfg["auth"], self.cfg["name"]
        secrets = self.secrets()
        for attempt in (1, 2):
            headers = dict(cfg.get("headers", {}))
            query = dict(params)
            kwargs: dict[str, Any] = {}
            if auth["type"] == "bearer":
                headers["Authorization"] = f"Bearer {secrets['api_key']}"
            elif auth["type"] == "header":
                prefix = f"{auth['prefix'].strip()} " if auth.get("prefix", "").strip() else ""
                headers[auth["header"]] = prefix + secrets["api_key"]
            elif auth["type"] == "query":
                query[auth["param"]] = secrets["api_key"]
            elif auth["type"] == "basic":
                kwargs["auth"] = (secrets["username"], secrets["password"])
            elif auth["type"] == "oauth2":
                headers["Authorization"] = f"Bearer {await self._bearer(client, secrets)}"
            if body is not None:
                kwargs["json"] = body
            status, answer = await self._read(
                client, cfg.get("method", "GET"), httpx.URL(url).copy_merge_params(query), headers=headers, **kwargs
            )
            if status == 401 and auth["type"] == "oauth2" and attempt == 1:
                self._token = None  # revoked early; sign in once more
                continue
            break
        logger.info("Custom feed request: feed=%s status=%d bytes=%d", cfg["id"], status, len(answer))
        if 200 <= status < 300 or status == 404:
            return status, answer
        if status in (401, 403):
            raise AccountLimitError(
                f"{name}: the API refused the key, or the plan does not include this address (HTTP {status})"
            )
        if status in (402, 429):
            # Not retried: a retry spends the same quota again.
            raise AccountLimitError(f"{name}: the plan's quota or rate limit is reached (HTTP {status})")
        if 300 <= status < 400:
            raise CustomFeedError(
                f"{name}: the API answered with a redirect (HTTP {status}), which is not followed; "
                "set url to the final address"
            )
        raise CustomFeedError(f"{name}: the API answered HTTP {status}")


def _set(body: dict[str, Any], path: str, value: Any) -> None:
    """Put ``value`` at a dotted path in a request body, making objects as needed."""
    *parents, last = path.split(".")
    for name in parents:
        if not isinstance(body.get(name), dict):
            body[name] = {}
        body = body[name]
    body[last] = value


# --- Feeds ------------------------------------------------------------------


class CustomFeedAdapter:
    """An operator's own indicator or CVE feed, as a ``SourceAdapter``."""

    def __init__(self, cfg: dict[str, Any], credentials: CredentialProvider) -> None:
        self.cfg = cfg
        self.name: str = cfg["name"]
        self.tier: int = cfg["tier"]
        self.api = _Api(cfg, credentials)
        # Keyed by the window's length when the feed sends one: one window's
        # records do not answer for another's.
        self._cache: dict[timedelta | None, tuple[list[dict[str, Any]], list[str], str, float]] = {}

    def _window(self, time_range: str) -> tuple[timedelta | None, list[str]]:
        """The window to ask for, and what was cut from the one asked of us."""
        timing = self.cfg.get("time")
        if timing is None:
            return None, []
        window = parse_time_range(time_range)
        limit = timing.get("max_days")
        if limit is not None and window > timedelta(days=limit):
            asked = math.ceil(window / timedelta(days=1))
            return timedelta(days=limit), [
                f"{self.name} takes at most {limit} days; the {asked} asked for were cut to that"
            ]
        return window, []

    def _since(self, window: timedelta) -> Any:
        """The window in the form this API takes it."""
        timing = self.cfg["time"]
        try:
            start = datetime.now(timezone.utc) - window
        except OverflowError:
            start = datetime(1970, 1, 1, tzinfo=timezone.utc)
        value: Any = {
            "iso": lambda: start.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "date": lambda: start.strftime("%Y-%m-%d"),
            "epoch": lambda: int(start.timestamp()),
            "epoch_ms": lambda: int(start.timestamp() * 1000),
            "hours": lambda: math.ceil(window / timedelta(hours=1)),
            "days": lambda: math.ceil(window / timedelta(days=1)),
        }[timing["format"]]()
        return timing["template"].replace("{since}", str(value)) if "template" in timing else value

    async def fetch(
        self, *, time_range: str = "7d", feed_types: list[str] | None = None
    ) -> FetchResult | VulnFetchResult:
        """Fetch, map and return the feed. ``feed_types`` has no meaning here."""
        window, notes = self._window(time_range)
        self.api.secrets()  # a missing key is known before any request, cached or not
        started = time.monotonic()
        params = {"feed": self.cfg["id"], "time_range": time_range}
        try:
            cached = self._cache.get(window)
            if cached is None or started >= cached[3]:
                records, cut, whole = await self._fetch_all(window)
                retrieved_at = datetime.now(timezone.utc).isoformat()
                keep = self.cfg.get("cache_minutes", DEFAULT_CACHE_MINUTES) * 60
                cached = (records, cut, retrieved_at, started + keep)
                if whole:
                    remember(self._cache, window, cached)
            records, cut, retrieved_at, _ = cached
        except Exception as exc:
            log_tool_call(
                "custom_fetch_feed", params, record_count=0,
                latency_ms=(time.monotonic() - started) * 1000, status="error", error=type(exc).__name__,
            )
            raise
        notes += cut
        latency_ms = (time.monotonic() - started) * 1000
        log_tool_call(
            "custom_fetch_feed", params, record_count=len(records), latency_ms=latency_ms,
            status="partial" if notes else "ok", error="; ".join(notes) or None,
        )
        shared = {
            "source": self.name,
            "tier": self.tier,
            "retrieved_at": retrieved_at,
            "record_count": len(records),
            "latency_ms": round(latency_ms, 1),
            "feed_types_fetched": [self.cfg["id"]],
            "partial_failure": notes,
        }
        if self.cfg["kind"] == "cves":
            return VulnFetchResult(vulns=list(records), **shared)
        return FetchResult(iocs=list(records), **shared)

    def _parse(self, body: bytes) -> tuple[Any, list[Any]]:
        """One answer as (the whole document, its records)."""
        cfg, name = self.cfg, self.name
        fmt = cfg.get("format", "json")
        if fmt in ("csv", "lines"):
            try:
                text = body.decode("utf-8-sig")
            except UnicodeDecodeError:
                raise UpstreamFormatError(f"{name}: the answer is not UTF-8 text") from None
            lines = [ln for ln in text.splitlines() if ln.strip() and not ln.lstrip().startswith("#")]
            if fmt == "lines":
                return None, [ln.strip() for ln in lines]
            try:
                rows = list(csv.DictReader(io.StringIO("\n".join(lines)), delimiter=cfg.get("delimiter", ",")))
            except csv.Error:
                raise UpstreamFormatError(f"{name}: the answer is not CSV that can be read") from None
            return None, rows
        try:
            document = json.loads(body)
        except (ValueError, RecursionError):
            raise UpstreamFormatError(f"{name}: the answer is not JSON") from None
        path = cfg.get("records", "objects" if fmt == "stix" else ".")
        found = lookup_path(document, path)
        if found is None:
            return document, []
        if found is _MISSING and fmt == "stix" and isinstance(document, dict) and set(document) <= {"more", "next"}:
            return document, []  # how TAXII 2.1 says that nothing matched
        if not isinstance(found, list):
            state = "holds no list" if found is not _MISSING else "is not there"
            raise UpstreamFormatError(f"{name}: no records in the answer: records ({path}) {state}")
        return document, found

    async def _fetch_all(self, window: timedelta | None) -> tuple[list[dict[str, Any]], list[str], bool]:
        """Every page, mapped: (records, why they are not all, whether to keep them)."""
        cfg = self.cfg
        paging = cfg.get("paging")
        by_default = "body" if cfg.get("method") == "POST" else "query"
        params = dict(cfg.get("params", {}))
        body = copy.deepcopy(cfg.get("body", {})) if cfg.get("method") == "POST" else None

        def put(block: dict[str, Any], value: Any) -> None:
            if block.get("in", by_default) == "body":
                _set(body, block["param"], value)  # type: ignore[arg-type]
            else:
                params[block["param"]] = value

        if window is not None:
            put(cfg["time"], self._since(window))
        kind = paging["type"] if paging else None
        limit = paging.get("max_pages", DEFAULT_MAX_PAGES) if paging else 1
        position = paging.get("start", 1 if kind == "page" else 0) if paging else 0

        url, raw, notes, whole = cfg["url"], [], [], True
        previous: bytes | None = None
        followed: set[str] = set()
        async with self.api.client() as client:
            for page in range(1, limit + 1):
                if kind in ("page", "offset"):
                    put(paging, position)
                try:
                    status, answer = await self.api.send(client, url, params, body)
                    if status == 404:
                        raise CustomFeedError(f"{self.name}: nothing at that address (HTTP 404); check url")
                    document, items = self._parse(answer)
                except (AccountLimitError, CustomFeedError, UpstreamFormatError) as exc:
                    if page == 1:
                        raise
                    # What was read is good, and it was paid for. Say what is not here.
                    logger.warning("Custom feed %s: page %d failed: %s", cfg["id"], page, type(exc).__name__)
                    notes.append(f"page {page} failed, so only the first {page - 1} were read: {exc}")
                    whole = False
                    break
                if kind in ("page", "offset") and items and answer == previous:
                    notes.append(
                        f"page {page} repeated page {page - 1}: the API does not page by "
                        f"{paging['param']}, so there may be records this did not read"
                    )
                    break
                previous = answer
                raw += items
                if kind is None:
                    break
                total = lookup_path(document, paging["total"]) if "total" in paging else None
                total = total if isinstance(total, int) and not isinstance(total, bool) else None
                if total is not None and len(raw) >= total:
                    break
                if kind in ("page", "offset"):
                    if len(items) < paging.get("size", 1):  # an empty page, at the least
                        break
                    position += 1 if kind == "page" else len(items)
                else:
                    if "more" in paging and lookup_path(document, paging["more"]) in (_MISSING, None, False, "", 0):
                        break
                    onward = _text(lookup_path(document, paging["path"]))
                    if onward is None or onward in followed:
                        break
                    followed.add(onward)
                    if kind == "cursor":
                        put(paging, onward)
                    else:
                        target = self._next(url, onward)
                        if target is None:
                            notes.append(
                                f"page {page + 1} is at another server, where the key must not go, "
                                f"so only the first {page} were read"
                            )
                            break
                        url, params = target, {}
                if page == limit:
                    notes.append(capped_note(self.name, len(raw), limit, total))
        records, unread = self._map(raw)
        if unread:
            notes.append(
                f"{unread:,} of {len(raw):,} records did not fit the settings under fields and were left out"
            )
        return records, notes, whole

    def _next(self, url: str, onward: str) -> str | None:
        """The next page's address; None unless it is the same server, over https."""
        try:
            target = urljoin(url, onward)
            return target if origin(target) == origin(self.cfg["url"]) else None
        except ValueError:
            return None

    def _map(self, raw: list[Any]) -> tuple[list[dict[str, Any]], int]:
        """Our records, and how many of theirs did not fit."""
        convert = _to_cves if self.cfg["kind"] == "cves" else _to_iocs
        out: list[dict[str, Any]] = []
        unread = 0
        for record in raw:
            mapped = convert(self.cfg, record)
            if mapped is None:
                unread += 1
            elif mapped is not _SKIP:
                out += mapped  # type: ignore[arg-type]
        if raw and unread == len(raw):
            raise UpstreamFormatError(
                f"{self.name}: {len(raw):,} records came back and none fits the settings under fields. "
                "Compare the paths and map there with one record from the vendor's documentation"
            )
        return out, unread


# --- Lookups ----------------------------------------------------------------


def indicator_type(value: str) -> str | None:
    """What kind of thing a caller asks about; None when it is none we know."""
    if re.fullmatch(r"(?i)CVE-[0-9]{4}-[0-9]{4,}", value):
        return "CVE"
    if re.fullmatch(r"[0-9a-fA-F]+", value) and len(value) in (32, 40, 64):
        return {32: "MD5", 40: "SHA1", 64: "SHA256"}[len(value)]
    kind = network_type(value)
    return kind if kind != "CIDR_Range" else None


def _fill(template: Any, value: str) -> Any:
    """``template`` with ``{indicator}`` filled in, inside lists and objects too."""
    if isinstance(template, str):
        return template.replace("{indicator}", value)
    if isinstance(template, dict):
        return {k: _fill(v, value) for k, v in template.items()}
    if isinstance(template, list):
        return [_fill(v, value) for v in template]
    return template


def _detail(value: Any) -> Any:
    """A looked-up value made safe to hand on: plain, clean and of bounded size."""
    if isinstance(value, bool) or (isinstance(value, (int, float)) and _number(value) is not None):
        return value
    if isinstance(value, list):
        return [d for item in value[:_MAX_LIST] if not isinstance(item, list) and (d := _detail(item)) is not None] or None
    if isinstance(value, str):
        # sanitize_ioc cleans and caps a free-text field; use the same rules.
        clean = sanitize_ioc({"associated_threat": value})
        return (clean or {}).get("associated_threat") or None
    return None


class CustomLookup:
    """An operator's own API that answers about one indicator at a time."""

    def __init__(self, cfg: dict[str, Any], credentials: CredentialProvider) -> None:
        self.cfg = cfg
        self.name: str = cfg["name"]
        self.tier: int = cfg["tier"]
        self.api = _Api(cfg, credentials)
        self._cache: dict[str, tuple[dict[str, Any], float]] = {}

    async def lookup(self, indicators: list[str]) -> dict[str, Any]:
        """Ask about each indicator, up to the feed's limit, and say what was not."""
        cfg = self.cfg
        self.api.secrets()
        started = time.monotonic()
        accepted = cfg.get("indicator_types")
        wanted: list[tuple[str, str]] = []
        unsupported: list[str] = []
        for raw in dict.fromkeys(i.strip() for i in indicators if isinstance(i, str)):
            kind = indicator_type(raw)
            if kind is None or (accepted and kind not in accepted):
                unsupported.append(raw[:_MAX_TEXT])
            else:
                wanted.append((raw, kind))
        limit = cfg.get("max_lookups", DEFAULT_MAX_LOOKUPS)
        results: list[dict[str, Any]] = []
        notes: list[str] = []
        failures = in_a_row = asked = empty = 0
        last: Exception | None = None
        async with self.api.client() as client:
            for value, kind in wanted:
                cached = self._cache.get(value)
                if cached is not None and time.monotonic() < cached[1]:
                    results.append(cached[0])
                    continue
                if asked == limit:
                    notes.append(f"stopped at max_lookups ({limit}); {len(wanted)} indicators were given")
                    break
                if asked and cfg.get("delay_seconds"):
                    await asyncio.sleep(cfg["delay_seconds"])
                asked += 1
                try:
                    result = await self._ask(client, value, kind)
                except AccountLimitError as exc:
                    if not results:
                        raise
                    notes.append(str(exc))
                    break
                except (CustomFeedError, UpstreamFormatError) as exc:
                    failures, in_a_row, last = failures + 1, in_a_row + 1, exc
                    if in_a_row == 3:
                        break
                    continue
                in_a_row = 0
                empty += result.pop("empty", False)
                results.append(result)
                if len(self._cache) >= _MAX_CACHED_LOOKUPS:
                    self._cache.clear()
                keep = cfg.get("cache_minutes", DEFAULT_CACHE_MINUTES) * 60
                self._cache[value] = (result, time.monotonic() + keep)
        if last is not None:
            if not results:
                raise last
            notes.append(f"{failures} lookups failed, the last: {last}")
        if empty:
            notes.append(
                f"{empty} answers held none of the values named under fields: the vendor knows nothing "
                "of those indicators, or the paths do not fit"
            )
        latency_ms = (time.monotonic() - started) * 1000
        log_tool_call(
            "custom_enrich_indicators", {"feed": cfg["id"], "indicators": len(indicators)},
            record_count=len(results), latency_ms=latency_ms,
            status="partial" if notes else "ok", error="; ".join(notes) or None,
        )
        done = {r["indicator"] for r in results}
        return {
            "results": results,
            "source": self.name,
            "tier": self.tier,
            "retrieved_at": datetime.now(timezone.utc).isoformat(),
            "record_count": len(results),
            "latency_ms": round(latency_ms, 1),
            "selected_from": len(wanted),
            "not_looked_up": [value for value, _ in wanted if value not in done],
            "unsupported": unsupported,
            "partial_failure": notes,
        }

    async def _ask(self, client: httpx.AsyncClient, value: str, kind: str) -> dict[str, Any]:
        cfg = self.cfg
        url = _fill(cfg["url"], quote(value, safe=""))
        body = _fill(cfg.get("body", {}), value) if cfg.get("method") == "POST" else None
        status, answer = await self.api.send(client, url, _fill(cfg.get("params", {}), value), body)
        result: dict[str, Any] = {"indicator": value, "type": kind, "source": self.name, "found": False}
        if status == 404:
            return result
        try:
            document = json.loads(answer)
        except (ValueError, RecursionError):
            raise UpstreamFormatError(f"{self.name}: the answer is not JSON") from None
        details = {}
        for label, spec in cfg["fields"].items():
            found = read_field(spec, document)
            if found is not _SKIP and (detail := _detail(found)) is not None:
                details[label] = detail
        if not details:
            return {**result, "empty": True}
        return {**result, "found": True, "details": details}
