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
   *outage* — plain ``CredentialError`` — still propagates, and so does a key
   that is there and cannot be sent, ``CredentialUnusableError``: a key with a
   curly quote pasted along with it, which the HTTP library would refuse with
   a ``UnicodeEncodeError``, a ``ValueError``, and so blame on the caller. An
   adapter that puts a key in a header reads it through
   ``vault.base.header_credential``.)

3. **Any other exception** (``httpx`` errors, ``RuntimeError``, parse failures)
   — **upstream/transient problem**. Retryable: the fan-out's backoff + circuit
   breaker engage, and the tool degrades to ``unverified``. One named
   exception: ``AccountLimitError`` (quota spent, or plan excludes the
   endpoint) degrades the same way but is non-retryable — retrying cannot
   change an account fact and only spends budget.

What a failure may say is part of the contract too. The fan-out, the tools that
ask one source, the prefetch and the logs describe a failure with ``audit.safe_reason``, which repeats the
message of an exception class defined in this package and, for anything else,
gives the class name alone (an HTTP status error: its status code). So an
adapter that wants its words read raises ``UpstreamError`` or a subclass
(``UpstreamFormatError``, ``UpstreamStatusError``), and writes the message from
fixed words: never from the response, and never from another library's text.

The trap: a **malformed upstream body** (a 200 with an unexpected shape) is case
3, NOT case 1 — do **not** raise ``ValueError`` for it (the tool would blame the
caller instead of degrading). Raise ``UpstreamFormatError`` (a ``RuntimeError``),
and read a body with ``read_json``: ``response.json()`` raises a ``ValueError``
of its own on a page that is not JSON. See ``adapters/cisa_kev.py::_parse_catalog``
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
rule inline with a more specific message, raising ``UpstreamFormatError`` (a
``RuntimeError`` subclass), so all degrade and retry the same way.
"""

from __future__ import annotations

import itertools
import re
import time
import io
import zlib
from dataclasses import dataclass, field
from datetime import timedelta
from typing import Any, Protocol, runtime_checkable

import httpx

from ..vault.base import CredentialUnusableError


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


class CallerInputError(ValueError):
    """The caller's own mistake (case 1), in words the caller is meant to read.

    A plain ``ValueError`` is the caller's mistake too, and a tool shows its
    message either way. This class is for a mistake that can reach the fan-out,
    which repeats only the messages of this package's own exception classes
    (``audit.safe_reason``): a ``time_range`` nobody can read should say so in
    every source's row, not read ``ValueError`` thirteen times.
    """


class UpstreamError(RuntimeError):
    """An upstream failure, told in this package's own words.

    A ``RuntimeError`` subclass on purpose: under the taxonomy above this is
    case 3, so the tool degrades to ``unverified`` and the fan-out retries.

    The class is also a promise about the message. ``audit.safe_reason`` repeats
    the message of an exception class defined in this package and nothing else,
    so whatever is written into one of these reaches the tool result, the log
    and the prefetch artifact. Write it from fixed words, a source name, a count
    or a status code: never from a response body, a header, an address, or the
    text of another library's exception.
    """


class UpstreamFormatError(UpstreamError):
    """A 200 response whose body could not be interpreted at all.

    A ``RuntimeError`` subclass on purpose: under the taxonomy above this is
    case 3, so the tool degrades to ``unverified`` and the fan-out retries.
    A ``ValueError`` here would be shown to the caller as their own mistake.
    """


class UpstreamStatusError(UpstreamError):
    """An answer with a failing HTTP status, named by its number alone.

    ``response.raise_for_status()`` writes the whole request address into its
    message. For a feed whose key rides in the query string (Shodan, Pulsedive)
    that is the key, in a message a test runner or a caller's log will print.
    """

    def __init__(self, source: str, status_code: int) -> None:
        super().__init__(f"{source} answered HTTP {status_code}")
        self.status_code = status_code



class AccountLimitError(RuntimeError):
    """The upstream refused this account: quota spent, or the plan excludes it.

    Still a ``RuntimeError``, so tools degrade rather than crash, but listed in
    the fan-out's non-retryable errors: retrying spends a budget that is either
    already gone or never existed. The weekly live check treats it as an
    account-side condition (xfail) rather than a code or feed failure.
    """

class ResponseTooLargeError(UpstreamError):
    """An answer larger than ``MAX_RESPONSE_BYTES``; the rest of it was not read."""


class ContentEncodingError(UpstreamError):
    """An answer whose ``Content-Encoding`` is not read: its body was left alone.

    More than one coding (``gzip, gzip``), or one that is neither gzip nor
    deflate. Each coding multiplies the one inside it, and only the outermost
    is read in steps: 1,412 bytes sent as gzip of gzip became 1.5 GB in this
    process before the size limit, which counts finished output, saw any of it.
    No feed here sends either, and every request asks for gzip or deflate only.
    """


# The most one answer may hold once decoded, the limit an operator's own feed
# already had (``custom/adapter.py``). The largest answers the built-in feeds
# send are NVD's and VulnCheck's pages, at under ten megabytes each.
MAX_RESPONSE_BYTES = 64 * 1024 * 1024

_UNREAD_HEADERS = (b"content-encoding", b"content-length", b"transfer-encoding")

# What is asked for, and so all that is decoded. ``httpx`` adds br and zstd to
# its own list when their libraries happen to be installed.
ACCEPT_ENCODING = "gzip, deflate"
# zlib's ``wbits`` for each coding: 16 + 15 reads a gzip wrapper, 15 a zlib one.
_WBITS = {"gzip": 16 + zlib.MAX_WBITS, "x-gzip": 16 + zlib.MAX_WBITS, "deflate": zlib.MAX_WBITS}
# The most that is decoded in one step, whatever the size of what arrived.
_DECODE_STEP = 1024 * 1024


def content_codings(response: httpx.Response) -> list[str]:
    """The content codings an answer names, in order, ``identity`` left out."""
    named = (value.strip().lower() for value in response.headers.get_list("content-encoding", split_commas=True))
    return [coding for coding in named if coding and coding != "identity"]


async def read_capped(response: httpx.Response, limit: int) -> bytes:
    """The decoded body of an answer that is still unread, ``limit`` bytes at most.

    Raises ``ContentEncodingError`` before any of the body is read when the
    answer names more than one content coding or one this does not decode, and
    ``ResponseTooLargeError`` as soon as the decoded body passes ``limit``.

    The body is decoded here, not by ``httpx``, which decodes each piece that
    arrives in one go: 64 kB of gzip is 64 MB, held next to what was already
    kept, before anything is counted. Here a piece is decoded ``_DECODE_STEP``
    bytes at a time and counted after each step. Neither error closes the
    answer; the caller does.
    """
    codings = content_codings(response)
    if len(codings) > 1:
        raise ContentEncodingError("the answer names more than one content coding; its body was not read")
    if codings and codings[0] not in _WBITS:
        raise ContentEncodingError(
            "the answer names a content coding other than gzip or deflate; its body was not read"
        )

    def too_large() -> ResponseTooLargeError:
        return ResponseTooLargeError(
            f"{response.request.url.host} answered with more than "
            f"{limit // 1024 ** 2} MiB; the rest was not read"
        )

    if response.is_stream_consumed:
        # A transport that handed the body over already read and decoded: a
        # test's, never the network's. There is nothing left to bound.
        if len(response.content) > limit:
            raise too_large()
        return response.content

    # Gathered in a ``BytesIO`` and not a ``bytearray``: handing a bytearray
    # over as ``bytes`` copies it, so a body of 63 MiB was held twice at that
    # moment, and ``getvalue`` hands over the buffer it already has.
    body, size = io.BytesIO(), 0
    coding = codings[0] if codings else None
    decoder = zlib.decompressobj(_WBITS[coding]) if coding else None
    first = True
    async for chunk in response.aiter_raw():
        if decoder is None:
            size += body.write(chunk)
            if size > limit:
                raise too_large()
            continue
        while True:
            step = min(_DECODE_STEP, limit + 1 - size)
            try:
                piece = decoder.decompress(chunk, step)
            except zlib.error:
                if first and coding == "deflate":
                    # Some servers send the bare stream without its zlib
                    # wrapper under this name; ``httpx`` reads both, too.
                    first, decoder = False, zlib.decompressobj(-zlib.MAX_WBITS)
                    continue
                raise httpx.DecodingError("the body is not what its Content-Encoding says") from None
            first = False
            size += body.write(piece)
            if size > limit:
                raise too_large()
            chunk = decoder.unconsumed_tail
            # A full step may have left output waiting with no input left over.
            if not chunk and len(piece) < step:
                break
    return body.getvalue()


class CappedAsyncClient(httpx.AsyncClient):
    """``httpx.AsyncClient`` that reads at most ``MAX_RESPONSE_BYTES`` of an answer.

    ``httpx`` reads a whole body into memory before an adapter sees any of it,
    and decompresses it on the way: 398 kB of gzip from a feed became 800 MB in
    this process. Every built-in adapter makes its client from this class, so
    every answer is read in pieces and refused, with ``ResponseTooLargeError``,
    once the decoded pieces pass the limit. What comes back is an ordinary
    ``httpx.Response`` holding the decoded body.

    Three things follow from reading this way:

    * The body of a redirect is not read at all. ``httpx`` reads one in full
      before it follows it, which is the same hole one hop earlier. The next
      request is the one ``httpx`` itself built (``next_request``), with the
      ``Authorization`` header already dropped when the host changes, and no
      client-level ``auth`` is applied to it a second time.
    * Only gzip and deflate are asked for (``ACCEPT_ENCODING``) and decoded, one
      coding to an answer. An answer that names two, or another, is refused
      with ``ContentEncodingError`` before its body is read (``read_capped``).
    * A caller that asks for a stream (``client.stream``) gets it unread and
      keeps its own limit. ``custom/adapter.py`` reads its answers with
      ``read_capped`` too, from a client of its own.

    The limit is on decoded bytes, and decoding stops at it: a piece is decoded
    ``_DECODE_STEP`` bytes at a time and counted after each step, however far it
    would expand. What is held at once while an answer is read is therefore the
    body so far (the limit at most), the room its buffer keeps spare as it
    grows, one step, and the piece that arrived (64 kB from the network). The
    body is handed over without a copy. What an adapter then makes of it, text
    and parsed records, is the adapter's and is not bounded here.

    Measured on CPython 3.13 against a loopback server, as the peak resident
    size of the process above where it started. 768 MiB of zeros sent as 782 kB
    of gzip, which is refused: 72 MiB (36 to 108); it was 135 MiB (35 to 170)
    when ``httpx`` decoded each piece whole. A body of 63 MiB, which is
    accepted: 71 MiB (35 to 106); it was 131 MiB (35 to 166) while the gathered
    body was copied into the answer.
    """

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        try:
            super().__init__(*args, **kwargs)
        except UnicodeEncodeError:
            # A header value that is not ASCII. Every header here is fixed text
            # but the key, so this is a key that cannot be sent; an adapter
            # says which one with ``vault.base.header_credential`` before it
            # gets here. Left as it is, the error is a ``ValueError``, and the
            # tool would blame the caller for the operator's key. Nothing is
            # chained: the error holds the whole value.
            raise CredentialUnusableError(
                "A credential of this feed holds a character that an HTTP header cannot carry: "
                "one outside plain ASCII. Save the key again exactly as its provider shows it."
            ) from None
        self.headers["Accept-Encoding"] = ACCEPT_ENCODING

    async def send(  # type: ignore[override]
        self,
        request: httpx.Request,
        *,
        stream: bool = False,
        auth: Any = httpx.USE_CLIENT_DEFAULT,
        follow_redirects: Any = httpx.USE_CLIENT_DEFAULT,
    ) -> httpx.Response:
        follow = self.follow_redirects if follow_redirects is httpx.USE_CLIENT_DEFAULT else follow_redirects
        history: list[httpx.Response] = []
        while True:
            response = await super().send(request, stream=True, auth=auth, follow_redirects=False)
            if not follow or response.next_request is None:
                break
            await response.aclose()
            history.append(response)
            if len(history) > self.max_redirects:
                raise httpx.TooManyRedirects("Exceeded maximum allowed redirects.", request=request)
            # The same request httpx would have sent next. ``httpx.Auth()`` adds
            # nothing: the headers a redirect may keep are already on it.
            request, auth = response.next_request, httpx.Auth()
        response.history = history
        if stream:
            return response

        try:
            body = await read_capped(response, MAX_RESPONSE_BYTES)
        finally:
            await response.aclose()

        # The same answer, already decoded: so without the headers that describe
        # an encoding the body no longer has.
        read = httpx.Response(
            response.status_code,
            headers=[(k, v) for k, v in response.headers.raw if k.lower() not in _UNREAD_HEADERS],
            content=body,
            request=response.request,
            extensions=response.extensions,
            history=history,
        )
        try:
            read.elapsed = response.elapsed
        except RuntimeError:  # a transport that handed over a body already read keeps no time
            pass
        return read


async def get_hiding_address(client: Any, source: str, url: str, **kwargs: Any) -> Any:
    """``client.get`` for a feed whose key rides in the address (Shodan, Pulsedive).

    An HTTP library error keeps the request, address and all, and some of its
    messages quote it. Nothing of it may leave the adapter, so the error raised
    here names the source and the kind of failure, and chains nothing for a
    traceback to print. Follow it with ``check_status``.
    """
    try:
        return await client.get(url, **kwargs)
    except httpx.HTTPError as exc:
        raise UpstreamError(f"{source} request failed: {type(exc).__name__}") from None


def check_status(response: Any, source: str) -> None:
    """``raise_for_status`` without the address: ``UpstreamStatusError`` unless 2xx."""
    if not response.is_success:
        raise UpstreamStatusError(source, response.status_code)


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
# The longest window anything here is asked for with a straight face.
MAX_TIME_RANGE = timedelta(days=36_500)


def parse_time_range(time_range: str) -> timedelta:
    """The length of a ``time_range`` such as ``24h``, ``7d``, ``3w`` or ``6mo``.

    Every adapter that sends the window upstream reads it here. Each used to
    read it for itself, and a unit one of them did not know was dropped, or
    became seven days, without a word. Anything else is the caller's mistake:
    ``CallerInputError``, a ``ValueError``, case 1 of the taxonomy above.
    """
    match = _TIME_RANGE_RE.fullmatch(time_range.strip())
    if match:
        try:
            window = int(match[1]) * _UNIT[match[2].lower()]
        except (OverflowError, ValueError):  # more time than Python can count
            window = None
        # A window past the limit is refused here, as the caller's mistake. The
        # feeds that turn one into a start date (``now - window``) ran off the
        # calendar with it, and an OverflowError is not a caller's error: five
        # such calls opened the feed's circuit for everyone.
        if window is not None and window <= MAX_TIME_RANGE:
            return window
    raise CallerInputError(
        f"Unrecognised time_range: {time_range[:40]!r}. Expected a positive whole number "
        "and a unit: m (minutes), h, d, w or mo (30 days), e.g. '24h', '7d', '3w', '6mo', "
        f"and no more than {MAX_TIME_RANGE.days:,} days in all."
    )


# How much an adapter remembers. A cache keyed by what the caller asked for (a
# window, an indicator, a CVE) gained an entry for every new question and never
# lost one: an entry past its time was replaced only when the same question came
# again. A window's entry is a whole feed, so few are kept; a lookup's is one
# small record.
MAX_CACHED_WINDOWS = 8
MAX_CACHED_LOOKUPS = 5000


def remember(cache: dict, key: Any, entry: tuple, limit: int = MAX_CACHED_WINDOWS) -> None:
    """Store ``entry`` under ``key`` in a cache that holds at most ``limit`` entries.

    ``entry`` ends with the ``time.monotonic()`` value it expires at, as every
    cache tuple here that is kept this way does. Entries that have run out are
    dropped first: on every insert into a small cache, where each is a whole
    feed, and when a large one is full. If that leaves no room, the oldest
    quarter goes, so that a full cache is not searched again on the next insert.
    """
    cache.pop(key, None)
    if len(cache) >= limit or limit <= 64:
        now = time.monotonic()
        for stale in [k for k, held in cache.items() if held[-1] <= now]:
            del cache[stale]
    if len(cache) >= limit:
        for oldest in list(itertools.islice(cache, max(1, limit // 4))):
            del cache[oldest]
    cache[key] = entry


def capped_note(source: str, kept: int, pages: int, total: object = None) -> str:
    """The ``partial_failure`` line of a fetch that stopped at its page limit."""
    known = isinstance(total, int) and not isinstance(total, bool) and total > kept
    of = f" of {total:,}" if known else ""
    return (
        f"{source}: stopped at its limit of {pages} pages with {kept:,}{of} records "
        "read; the rest of the time range is not covered"
    )


def broken_off_note(source: str, page: int, reason: str, kept: int) -> str:
    """The ``partial_failure`` line of a walk that ended at a page that failed.

    For a page after the first: what was read before it is kept. ``reason`` is
    ``audit.safe_reason``'s.
    """
    return f"{source}: stopped at page {page} ({reason}); the {kept:,} records read before it are kept"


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
