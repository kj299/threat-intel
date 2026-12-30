"""Adapter contract: the ``SourceAdapter`` protocol, ``FetchResult``, and the
exception taxonomy every adapter (IOC and CVE) must follow.

Error taxonomy (load-bearing — the server tools and fan-out branch on it)
------------------------------------------------------------------------
An adapter's ``fetch`` signals three *different* kinds of failure with three
*different* exception classes. Getting this wrong is a real bug: it decides
whether a single-feed tool **crashes** or **degrades**, and whether the fan-out
**retries** and **trips the circuit breaker**.

1. ``ValueError`` — **caller error** (unknown ``feed_types``, malformed
   ``time_range``). The value the *caller* passed is invalid. The server tool
   raises it again as a ``CallerError``, whose message the client is shown; the fan-out treats it as a
   non-retryable config error. Raise it ONLY for bad caller input.

2. ``CredentialError`` / ``KeyError`` (incl. ``CredentialNotFoundError``) —
   **credential/config problem** (missing or unreadable key). Non-retryable,
   does not trip the breaker, and the tool degrades it to an ``unverified``
   Coverage-Ledger entry. Fetch the key *before* opening the client so this
   fires fast. (Optional-credential feeds like NVD catch only
   ``CredentialNotFoundError`` and fall back to unauthenticated; a provider
   *outage* — plain ``CredentialError`` — still propagates.)

3. **Any other exception** (``httpx`` errors, ``RuntimeError``, parse failures)
   — **upstream/transient problem**. Retryable: the fan-out's backoff + circuit
   breaker engage, and the tool degrades to ``unverified``. One named
   exception: ``AccountLimitError`` (quota spent, or plan excludes the
   endpoint) degrades the same way but is non-retryable — retrying cannot
   change an account fact and only spends budget.

The trap: a **malformed upstream body** (a 200 with an unexpected shape) is case
3, NOT case 1 — do **not** raise ``ValueError`` for it (the tool would blame the
caller instead of degrading). Raise ``RuntimeError``, and read a body with
``read_json``: ``response.json()`` raises a ``ValueError`` of its own on a page
that is not JSON. See ``adapters/cisa_kev.py::_parse_catalog``
for the reference pattern, and ``tests/test_server_smoke.py`` for the guard that
every single-feed tool degrades — never raises — on a malformed body.

Per-feed-type partial failure is orthogonal to the above: if *some* requested
feed types succeed, return them with ``partial_failure`` populated; only when
*every* requested type fails do you ``raise`` (a swallowed total failure would
disable the breaker and retry — see ``resilience.py``).

Empty results (the silent half of the same trap)
------------------------------------------------
Raising correctly is only half the contract. An adapter must also refuse to
report a confident ``0 records`` from a body it could not read, because an
empty result set is indistinguishable from a quiet week. Every feed adapter the
server registers enforces this; all but ThreatFox, OSV and the operator's own feeds (``custom/``) do it
through ``guard_parsed`` below (see its docstring for the rule). Those apply the
rule inline with a more specific message: ThreatFox raises ``RuntimeError``, the
others ``UpstreamFormatError`` (a ``RuntimeError`` subclass), so all degrade and
retry the same way.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import timedelta
from typing import Any, Protocol, runtime_checkable


@dataclass
class FetchResult:
    """Normalised result from a single adapter fetch call."""

    iocs: list[dict[str, Any]]
    source: str
    tier: int
    retrieved_at: str          # ISO 8601 UTC timestamp
    record_count: int
    latency_ms: float
    feed_types_fetched: list[str]
    # Why this fetch is not complete: feed types that failed, and caps that bound
    # it (``capped_note``, ``full_note``, Pulsedive's one-page limit). Non-empty means the
    # fan-out reports the source as partial -- a capped sample is partial
    # coverage, and the ledger must say so (R4).
    partial_failure: list[str] = field(default_factory=list)


class UpstreamFormatError(RuntimeError):
    """A 200 response whose body could not be interpreted at all.

    A ``RuntimeError`` subclass on purpose: under the taxonomy above this is
    case 3, so the tool degrades to ``unverified`` and the fan-out retries.
    A ``ValueError`` here would be shown to the caller as their own mistake.
    """



class AccountLimitError(RuntimeError):
    """The upstream refused this account: quota spent, or the plan excludes it.

    Still a ``RuntimeError``, so tools degrade rather than crash, but listed in
    the fan-out's non-retryable errors: retrying spends a budget that is either
    already gone or never existed. The weekly live check treats it as an
    account-side condition (xfail) rather than a code or feed failure.
    """

def read_json(response: Any, source: str) -> Any:
    """The body of an answer as JSON, or ``UpstreamFormatError`` when it is not JSON.

    ``response.json()`` raises ``JSONDecodeError``, which IS a ``ValueError``: a
    maintenance page served with a 200 was taken for the caller's mistake, so the
    tool failed instead of reporting the feed ``unverified``. Never call
    ``.json()`` on a response in an adapter.
    """
    try:
        return response.json()
    except ValueError as exc:
        # The body is untrusted and may be anything, so none of it is repeated.
        raise UpstreamFormatError(f"{source} answered with a body that is not JSON") from exc


def guard_parsed(
    source: str,
    *,
    envelope_found: bool,
    envelope_desc: str,
    items_seen: int,
    items_understood: int,
) -> None:
    """Refuse to report a confident ``0 records`` from an unreadable body.

    An empty result is indistinguishable from a quiet week, so a total parse
    failure reads as ordinary low volume. ThreatFox returned a 1 MB HTTP 200
    that parsed to zero records for an unknown length of time before a manual
    live run caught it (#100); every adapter had the same exposure (#106).

    Three cases, and only the third is an error:

    ===========================================  ==========================
    Nothing in the payload                       ``0``, no error
    Items present and understood, none retained  ``0``, no error
    Items present, **none** understood           ``UpstreamFormatError``
    ===========================================  ==========================

    The middle case is what stops this becoming a false-alarm generator: a
    ThreatFox batch of nothing but file hashes, or a GreyNoise page whose rows
    are all below our confidence floor, legitimately yields no *network* IOCs.
    Those rows were still parsed, so they count as understood.

    ``envelope_found`` is a presence check, not a truthiness check: a body
    carrying ``{"data": []}`` really is an empty result set, while one with no
    ``data`` key at all is a response we failed to recognise. Callers must test
    ``"data" in body``, never ``if body.get("data")``.

    For paginated fetches, pass the totals for the whole fetch — an empty final
    page is normal termination, not a format break.
    """
    if not envelope_found:
        raise UpstreamFormatError(
            f"{source} response did not contain {envelope_desc}. The response "
            "parsed but carried nothing we recognise — the API shape has "
            "probably changed upstream. Refusing to report this as 0 records."
        )
    if items_seen and not items_understood:
        raise UpstreamFormatError(
            f"{source} returned {items_seen} record(s), none of them in a "
            "recognisable shape. The record layout has probably changed "
            "upstream. Refusing to report this as 0 records."
        )


# The units the skill's own time_range takes (h, d, w, mo; see the schema's
# pattern), plus minutes. A month is 30 days, as in the skill's 30d and 90d presets.
_UNIT = {
    "m": timedelta(minutes=1),
    "h": timedelta(hours=1),
    "d": timedelta(days=1),
    "w": timedelta(weeks=1),
    "mo": timedelta(days=30),
}
_TIME_RANGE_RE = re.compile(r"([1-9][0-9]*)\s*(mo|[mhdw])", re.IGNORECASE)


def parse_time_range(time_range: str) -> timedelta:
    """The length of a ``time_range`` such as ``24h``, ``7d``, ``3w`` or ``6mo``.

    Every adapter that sends the window upstream reads it here. Each used to
    read it for itself, and a unit one of them did not know was dropped, or
    became seven days, without a word. Anything else is the caller's mistake:
    ``ValueError``, case 1 of the taxonomy above.
    """
    match = _TIME_RANGE_RE.fullmatch(time_range.strip())
    if match:
        try:
            return int(match[1]) * _UNIT[match[2].lower()]
        except (OverflowError, ValueError):  # more time than Python can count
            pass
    raise ValueError(
        f"Unrecognised time_range: {time_range[:40]!r}. Expected a positive whole number "
        "and a unit: m (minutes), h, d, w or mo (30 days), e.g. '24h', '7d', '3w', '6mo'."
    )


def capped_note(source: str, kept: int, pages: int, total: object = None) -> str:
    """The ``partial_failure`` line of a fetch that stopped at its page limit."""
    known = isinstance(total, int) and not isinstance(total, bool) and total > kept
    of = f" of {total:,}" if known else ""
    return (
        f"{source}: stopped at its limit of {pages} pages with {kept:,}{of} records "
        "read; the rest of the time range is not covered"
    )


def full_note(source: str, limit: int) -> str:
    """The ``partial_failure`` line of a one-request feed that came back full."""
    return (
        f"{source}: returned {limit:,} records, the most one request may ask for; "
        "any beyond them are not covered"
    )


@runtime_checkable
class SourceAdapter(Protocol):
    name: str
    tier: int

    async def fetch(
        self,
        *,
        time_range: str,
        feed_types: list[str] | None = None,
    ) -> FetchResult:
        """Fetch indicators and return them normalised to ioc_network schema shape."""
        ...
