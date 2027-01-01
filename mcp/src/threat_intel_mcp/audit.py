"""Structured audit logging with automatic secret redaction.

A completed fetch is logged with: tool name, input parameters (redacted by the
caller), record count, latency, and outcome (ok, partial or error). Some failed
fetches degrade without an entry. Raw response bodies, auth
headers, and query strings carrying credentials are never logged.
"""

from __future__ import annotations

import logging
import re
from typing import Any
from urllib.parse import quote, quote_plus

import httpx

from .secret_fields import SECRET_HEADERS

logger = logging.getLogger("threat_intel_mcp.audit")

# Patterns that look like credentials in a URL query string or header value,
# each paired with the replacement that neutralises it. Every pattern keeps the
# *name* of what was redacted (so logs stay debuggable) and drops the value.
#
# The replacement is per-pattern for a reason: a single generic replacement that
# assumed a ``name=value`` shape silently failed on the scheme-prefixed forms —
# ``Bearer <token>`` has no ``=``, so splitting on ``=`` returned the whole match
# and produced ``Bearer <token>=[REDACTED]``, i.e. the secret was still in the
# log while *looking* redacted. Keep the name in group 1 of every pattern.
#
# The first two patterns cover REST, which is how every shipped adapter
# authenticates. The rest cover the shapes the *protocol* credential bundles in
# `vault/protocols.py` hold (issue #1: gRPC / MQTT / WebSocket / GraphQL). Those
# were unprotected: a gRPC mTLS private key, an MQTT `user:pass@host` connection
# string and a quoted `'Authorization': 'token …'` header each passed through
# this function unchanged, because none of them is a `name=value` pair. The
# credential *storage* for those protocols shipped; the redaction did not
# follow it.
#
# Two rules about the patterns themselves, both from the 2027-01-01 review:
#
# * **Order.** The PEM patterns run first. A key block rendered inside a
#   ``name='value'`` pair (the repr of a credential bundle) was bitten by the
#   ``key=`` pattern up to its first space, which took the BEGIN marker with it;
#   the block pattern then no longer matched, and the whole key body stayed.
# * **Bounds.** Every repetition that can be restarted at each position has an
#   upper limit. ``[a-z][a-z0-9+.\-]*://`` was tried from every letter of a
#   line and ran to its end each time: 200,000 characters of ``a.a.a.`` took 78
#   seconds, on the event loop, for one log line. ``redact_url`` also cuts its
#   input to ``_MAX_REDACT_CHARS`` before any pattern runs.
_SECRET_PATTERNS = [
    # PEM blocks — gRPC mTLS client keys. Matched whole rather than line-by-line
    # because a partially redacted key is still a leaked key.
    (
        re.compile(
            r"(?is)-----BEGIN ([A-Z ]{0,40}PRIVATE KEY|CERTIFICATE)-----.{0,16384}?-----END \1-----"
        ),
        r"[REDACTED \1]",
    ),
    # A block with no end in what is left of the text: its end was cut off with
    # the rest of an over-long line, or never sent. Everything from the marker
    # on goes, since what follows a BEGIN is the key.
    (
        re.compile(r"(?is)-----BEGIN ([A-Z ]{0,40}PRIVATE KEY)-----.*\Z"),
        r"[REDACTED \1]",
    ),
    (
        # (?<![A-Za-z]) rather than \b. Without any boundary, `key` matched
        # inside any word ending in those letters and a benign `monkey=banana`
        # logged as `monkey=[REDACTED]` — safe, but the log then lies about
        # what was there. \b is the wrong fix: in `access_token=` the boundary
        # before `token` sits after `_`, which is a word character, so \b did
        # not match and a real WebSocket token leaked. Rejecting only a
        # preceding *letter* keeps `monkey` out and `access_token` in.
        #
        # The value may be quoted, as a repr or a shell line writes it:
        # password='correct horse battery staple'. Read to the first space, that
        # left everything after the first word in the log.
        re.compile(
            r"(?i)(?<![A-Za-z])(api[_-]?token|api[_-]?key|token|key|secret|password)="
            r"(?:'[^']{0,4096}'|\"[^\"]{0,4096}\"|[^&\s]+)"
        ),
        r"\1=[REDACTED]",
    ),
    (
        re.compile(r"(?i)\b(Bearer|Basic)\s+[A-Za-z0-9\-._~+/]+=*"),
        r"\1 [REDACTED]",
    ),
    # URL userinfo — `mqtts://alice:hunter2@broker:8883`. The username is kept:
    # knowing *which* principal connected is exactly what an audit log is for.
    (
        re.compile(r"(?i)\b([a-z][a-z0-9+.\-]{0,31}://[^\s:/@]{1,255}):[^\s@]{1,1024}@"),
        r"\1:[REDACTED]@",
    ),
    # Quoted auth values — how header dicts and client kwargs render in a log
    # line: {'Authorization': 'token abc'}. The value is matched as a whole
    # quoted string: a scheme-prefixed value like 'token abc' contains a space,
    # and an unquoted-value pattern stopped at it, leaving the secret in the log
    # directly after the [REDACTED] marker.
    (
        re.compile(
            r"(?i)(['\"](?:authorization|api[_-]?token|api[_-]?key|token|secret|password)"
            r"['\"]\s{0,16}:\s{0,16})(['\"])[^'\"]{0,4096}\2"
        ),
        r"\1\2[REDACTED]\2",
    ),
    # Bare colon-separated form — `password: hunter2` in a connection log.
    (
        re.compile(
            r"(?i)(?<![A-Za-z])(authorization|api[_-]?token|api[_-]?key|token|secret|password)"
            r"(\s{0,16}:\s{0,16})[^\s,'\"}\]]+"
        ),
        r"\1\2[REDACTED]",
    ),
]


# The patterns above know a secret by its name. An operator's own feed can call its
# key anything (`?auth=`, `X-Vendor-Id:`), so the values themselves are kept here, in
# every spelling a URL gives them, and removed wherever they stand.
#
# Kept in the order last registered, and bounded: an OAuth token is replaced
# every few minutes for as long as the server runs, and each one added three
# spellings here for good. The oldest go first, and a value still in use is
# registered again each time it is used (``custom/adapter.py``), so it stays.
_SECRET_VALUES: dict[str, None] = {}
_MAX_SECRET_VALUES = 3072  # three spellings each of a thousand keys and tokens
_MAX_SECRET_LENGTH = 8192


def register_secret(value: str) -> None:
    """Keep ``value`` out of every log line this module filters, from now on.

    A value under four characters is left alone: replacing it would rewrite half
    of every line, and nothing that short is a key.
    """
    if not 4 <= len(value) <= _MAX_SECRET_LENGTH:
        return
    for form in (value, quote(value, safe=""), quote_plus(value)):
        _SECRET_VALUES.pop(form, None)
        _SECRET_VALUES[form] = None
    while len(_SECRET_VALUES) > _MAX_SECRET_VALUES:
        del _SECRET_VALUES[next(iter(_SECRET_VALUES))]


# The most text one call looks at. A log line or a reason longer than this is
# cut, and says by how much: no honest line is this long, and a pattern is only
# as cheap as the text it runs over.
_MAX_REDACT_CHARS = 16_384

_HEADER_VALUE_RE = re.compile(
    r"(?i)([\"'](?:" + "|".join(map(re.escape, SECRET_HEADERS))
    + r")[\"']\s{0,16}:\s{0,16})([\"'])[^\"']{0,4096}\2"
)


def redact_url(url: str) -> str:
    """Remove credential-bearing query parameters and auth schemes before logging.

    Text over ``_MAX_REDACT_CHARS`` is cut to that first and ends with a note of
    how much was left out.
    """
    dropped = len(url) - _MAX_REDACT_CHARS
    if dropped > 0:
        # What lies past the cut is never shown. It is looked at once, so that
        # a known value lying across the cut is seen whole: it starts in what
        # is shown and ends in what is not, and everything from its start goes.
        # Cutting a little past, replacing, then cutting again by length did
        # not do that: each value replaced before the cut shortens the text,
        # which slid what lay past the first cut back under the second, and
        # there the first half of a value the first cut had gone through was
        # left standing, 888 characters of it after two long values.
        past = url[_MAX_REDACT_CHARS : _MAX_REDACT_CHARS + _MAX_SECRET_LENGTH]
        url = url[:_MAX_REDACT_CHARS]
        starts = []
        for value in _SECRET_VALUES:
            reach = len(value) - 1
            if reach < 1:
                continue
            shown = url[-reach:]
            at = (shown + past[:reach]).find(value)
            if at >= 0:
                starts.append(len(url) - len(shown) + at)
        if starts:
            # From the earliest start: two known values can both lie across
            # the cut, one beginning before the other.
            url = url[: min(starts)] + "[REDACTED]"
    for value in sorted(_SECRET_VALUES, key=len, reverse=True):
        url = url.replace(value, "[REDACTED]")
    url = _HEADER_VALUE_RE.sub(r"\1\2[REDACTED]\2", url)
    for pattern, replacement in _SECRET_PATTERNS:
        url = pattern.sub(replacement, url)
    if dropped > 0:
        # Bounded once more, after everything is replaced: a marker is longer
        # than a short value, so the text can have grown. Nothing that was
        # recognised is left standing by now, so this cut goes through none.
        url = url[:_MAX_REDACT_CHARS] + f" ...[{dropped} more characters not shown]"
    return url


# The longest reason kept. The longest message this package writes today is
# Pulsedive's account-limit explanation, at under 400 characters.
_REASON_MAX = 500
_PACKAGE = __name__.rpartition(".")[0]


def safe_reason(exc: BaseException) -> str:
    """Why something failed, as one line that may be returned, logged and stored.

    The text of an exception is written by whoever raised it, and most of them
    are not ours. The HTTP library quotes a header value it refuses, which is the
    key. ``int()`` quotes what it could not read, which is the feed's text. An
    HTTP status error carries the whole address, key included. Removing known
    secret shapes afterwards (``redact_url``) does not help with a value that has
    no shape, so the rule here is the other way round:

    * an exception class defined in this package says what it says, cut to one
      bounded line, without invisible characters, and with ``redact_url`` applied;
    * an HTTP status error is its status code;
    * anything else is the name of its class and nothing more.

    ``adapters.base.UpstreamError`` and its subclasses are how an adapter says
    something that is kept.
    """
    name = type(exc).__name__
    if isinstance(exc, httpx.HTTPStatusError):
        return f"{name}: HTTP {exc.response.status_code}"
    module = type(exc).__module__ or ""
    if module != _PACKAGE and not module.startswith(_PACKAGE + "."):
        return name
    # Redacted first and bounded afterwards. The other order cut the message
    # to its length and then looked for what to redact: a known value lying
    # across that cut was no longer whole, so it was not recognised, and its
    # first half stayed in the reason. ``redact_url`` bounds its own work.
    text = redact_url(str(exc))
    text = " ".join("".join(ch if ch.isprintable() else " " for ch in text).split())
    if len(text) > _REASON_MAX:
        text = text[:_REASON_MAX] + "..."
    return f"{name}: {text}" if text else name


def redact_headers(headers: dict[str, str]) -> dict[str, str]:
    """Return a copy of headers with Authorization and similar fields redacted."""
    sensitive = set(SECRET_HEADERS)
    return {
        k: "[REDACTED]" if k.lower() in sensitive else v
        for k, v in headers.items()
    }


class _RedactingFilter(logging.Filter):
    """Redact credential-bearing substrings from third-party log records.

    httpx logs every request at INFO including the full URL — for APIs that
    authenticate via a query parameter (Shodan's ``key=``), that would write
    the API key to the server log. This filter rewrites such records in place.
    """

    def filter(self, record: logging.LogRecord) -> bool:
        try:
            message = record.getMessage()
        except Exception:
            return True
        redacted = redact_url(message)
        if redacted != message:
            record.msg = redacted
            record.args = ()
        return True


# Loggers the filter is installed on, at import time — every adapter imports
# this module, so third-party request logging is always credential-safe.
#
# The protocol entries are not speculative. `vault/protocols.py` holds typed
# credential bundles for gRPC, MQTT, WebSocket and GraphQL (issue #1), and each
# of those client libraries logs through its own logger, none of which was
# covered while only httpx/httpcore were listed. A credential bundle whose
# transport logs unfiltered is a credential in the log.
#
# Filters attach to a logger by name whether or not the library is installed, so
# listing one that is not a dependency yet costs nothing and closes the gap
# before the first protocol feed is wired rather than after.
REDACTED_LOGGERS = (
    # REST — every shipped adapter
    "httpx",
    "httpcore",
    # Protocol transports, per vault/protocols.py
    "websockets",  # WebSocketCredentials
    "paho",  # MQTTCredentials (paho-mqtt logs under "paho.mqtt.client")
    "paho.mqtt",
    "grpc",  # GRPCCredentials (mTLS cert/key)
    "gql",  # GraphQLCredentials
    "gql.transport",
)

for _logger_name in REDACTED_LOGGERS:
    logging.getLogger(_logger_name).addFilter(_RedactingFilter())


def log_tool_call(
    tool_name: str,
    params: dict[str, Any],
    *,
    record_count: int,
    latency_ms: float,
    status: str = "ok",
    error: str | None = None,
) -> None:
    """Emit a single structured audit log entry for a completed tool invocation."""
    entry: dict[str, Any] = {
        "event": "tool_call",
        "tool": tool_name,
        "params": params,   # caller must pre-redact any sensitive param values
        "record_count": record_count,
        "latency_ms": round(latency_ms, 1),
        "status": status,
    }
    if error:
        entry["error"] = error
    if status == "ok":
        logger.info("%s", entry)
    else:
        logger.warning("%s", entry)


def configure_logging() -> None:
    """Protect application output handlers, including propagated child records.

    Embedders adding their own handlers must attach _RedactingFilter to those
    handlers too. Logger filters alone do not cover descendants.
    """
    logging.basicConfig()
    for handler in logging.getLogger().handlers:
        if not any(isinstance(f, _RedactingFilter) for f in handler.filters):
            handler.addFilter(_RedactingFilter())
