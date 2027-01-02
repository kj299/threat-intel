"""MISP ZeroMQ pub-sub adapter — the first concrete :class:`ProtocolAdapter`.

Issue #162. This proves the **transport abstraction** works against something
real: ``ProtocolAdapter`` had no live subclass, and a base class with no
implementation is a design sketch.

─── It proves nothing about credential handling ─────────────────────────────

**This adapter sends no credential**, so it loads no bundle and exercises none
of ``vault/protocols.py``. MISP's publisher asks for none unless a user name is
set: then it runs ZeroMQ's PLAIN check (``ZeroMQ_username`` and
``ZeroMQ_password``, in ``mispzmq.py`` of MISP 2.4 and 2.5, read 2027-01-02) and
refuses this adapter, which says so in ``partial_failure``. Until that date this
docstring said MISP had no authentication at all. PLAIN does not encrypt, so
network isolation is needed either way.

That distinction is the whole reason #162 was narrowed away from #1's scope. A
merged ZeroMQ adapter is not evidence that the protocol credential path works;
that stays unexercised until a feed with real auth appears.

─── The contract, read rather than recalled ─────────────────────────────────

From MISP's own subscriber tool (``MISP/tools/misp-zmq/sub.py``):

    socket = context.socket(zmq.SUB)
    socket.setsockopt(zmq.SUBSCRIBE, b'')
    message = socket.recv()
    topic, s, m = message.decode('utf-8').partition(" ")

**One frame**, topic and JSON separated by the **first space** — not a multipart
message, which is the natural assumption and is wrong. Getting this from the
source rather than from memory is the same discipline that the ThreatFox
comma-then-space dialect earned the hard way (#100), where a plausible guess
returned 0 IOCs from a live 1 MB response.

─── Why a bounded collection window ─────────────────────────────────────────

A subscriber is a stream; ``fetch_all_iocs`` is request/response. This adapter
collects for a bounded window per call and returns what arrived. The trade is
explicit: **messages published between calls are missed.** A background
subscriber draining into a buffer would capture everything, but it would
introduce this server's first long-lived task and the lifecycle it drags along,
which is a larger change than "prove the transport works" warrants. If the gap
matters in practice, that is the follow-up — and it is a behaviour change worth
making deliberately rather than by accident.
"""

from __future__ import annotations

import asyncio
import ipaddress
import json
import logging
import sys
from typing import Any

from ..adapters.base import UpstreamFormatError, guard_parsed
from .base import ProtocolAdapter

logger = logging.getLogger(__name__)

# Channels that carry indicators. The others (`misp_json_user`,
# `misp_json_organisation`) are administrative, and `misp_json_self` is a
# keep-alive handled separately below.
INDICATOR_TOPICS = ("misp_json", "misp_json_attribute")

# Published when MISP has had nothing else to publish for ten seconds (``blpop``
# with ``timeout=10`` in ``mispzmq.py``, MISP 2.4 and 2.5), so a working channel
# is never silent for much longer. This is what distinguishes
# "connected, nothing published" from "never connected" — the transport-level
# form of the empty-parse distinction in #106. Without it, a silent window and a
# broken subscription look identical, and reporting a confident `0` from a
# connection that never opened is exactly the failure that guard exists for.
KEEPALIVE_TOPIC = "misp_json_self"

# A window this long with no frame at all is a broken subscription: three times
# the ten seconds above, so that one late keep-alive is not taken for it. It was
# 61 seconds, from a keep-alive believed to come once a minute.
SILENCE_IS_BROKEN_SECONDS = 30

# What one window may take in. Nothing proves to this adapter who is at the other
# end (PLAIN, where it is used, checks the subscriber), so whoever is there is
# the feed, and each of these is a limit on what that end
# can make this process hold. A published MISP event can be large, so the frame
# limit is high, and the others are set with that in mind.
#
# * ``MAX_FRAME_BYTES``: the socket refuses a larger frame and closes the
#   connection. ZeroMQ does not reconnect after that, so the window ends there,
#   and says so in ``partial_failure``.
# * ``MAX_QUEUED_FRAMES``: how many frames ZeroMQ holds for this reader while it
#   is busy with one. ZeroMQ's own default is 1,000, which at the frame limit is
#   16 GB. Past this the publisher's side queues and then drops, as it does for
#   any subscriber that falls behind.
# * ``MAX_RECORDS`` and ``MAX_HELD_BYTES``: what is kept of a window. Only the
#   fields ``_normalize`` reads are kept of each attribute (``_kept``), each cut
#   to a length, and the window stops, and says so, at this many records or this
#   much text. Forty frames under the frame limit, each one attribute with a
#   15 MiB comment, used to leave 600 MiB held.
#
# What is not bounded by a number here: one frame while it is being parsed,
# which takes several times its own size for that moment (the bytes, the text,
# and the parsed objects), so at most a few times ``MAX_FRAME_BYTES``.
#
# Measured with a publisher in another process sending frames of 15 MiB as fast
# as it could, as the peak resident size of the reading process above where it
# began: 198 MiB (38 to 236) for 40 frames and the same for 120, which is the
# queue, the frame in hand and its parse. For the 40 it was 1,038 MiB (37 to
# 1,076) when the whole attribute was kept and the queue was ZeroMQ's own.
MAX_FRAME_BYTES = 16 * 1024 * 1024
MAX_QUEUED_FRAMES = 8
MAX_RECORDS = 50_000
MAX_HELD_BYTES = 32 * 1024 * 1024

# The longest an attribute's fields are kept. A value past its limit is not cut
# but left out, record and all: a clipped indicator is another indicator (R3).
# The sanitiser drops a value over 2,048 characters after it has removed hidden
# ones, so twice that loses nothing it would have kept.
_MAX_VALUE_CHARS = 4096
_MAX_COMMENT_CHARS = 200
_MAX_CATEGORY_CHARS = 512
_MAX_TYPE_CHARS = 64

# How long a closed connection is given to start reconnecting before it is
# taken as closed for good. ZeroMQ announces the retry in the same instant.
_RECONNECT_GRACE_SECONDS = 0.25

# MISP attribute type -> ioc_network type, where ``_ADDRESS`` is settled by the
# value (``_address_type``). MISP has ~100 attribute types; only
# the network ones map. Anything absent is skipped rather than guessed, which is
# why `_normalize` returns None instead of inventing a type.
_ADDRESS = "address"
_TYPE_MAP = {
    "ip-src": _ADDRESS,
    "ip-dst": _ADDRESS,
    "ip-src|port": _ADDRESS,
    "ip-dst|port": _ADDRESS,
    "domain": "Domain",
    "hostname": "Domain",
    "domain|ip": "Domain",
    "url": "URL",
    "uri": "URL",
    "user-agent": "User_Agent",
    "ja3-fingerprint-md5": "JA3",
    "jarm-fingerprint": "JARM",
    "x509-fingerprint-sha1": "SSL_Certificate_Hash",
    "x509-fingerprint-sha256": "SSL_Certificate_Hash",
    "x509-fingerprint-md5": "SSL_Certificate_Hash",
}


class MISPZMQAdapter(ProtocolAdapter):
    """Subscribe to a MISP ZeroMQ pub-sub channel for a bounded window.

    The endpoint is **operator-supplied**; no hostname is committed, per the
    bring-your-own-endpoint rule the base class documents. MISP's own default is
    ``tcp://127.0.0.1:50000``, but a default here would be a guess about someone
    else's deployment.
    """

    name = "MISP (ZeroMQ)"
    tier = 6
    protocol = "zmq"

    def __init__(
        self,
        endpoint: str,
        *,
        window_seconds: float = 5.0,
        topics: tuple[str, ...] = INDICATOR_TOPICS,
    ) -> None:
        if not endpoint:
            raise ValueError(
                "MISPZMQAdapter requires an endpoint, e.g. 'tcp://10.0.0.5:50000'. "
                "No default is committed: MISP's own default is localhost-only and "
                "assuming it would be a guess about the operator's deployment."
            )
        self.endpoint = endpoint
        self.window_seconds = window_seconds
        self.topics = topics

    # ─── Transport ───────────────────────────────────────────────────────────

    async def _collect(
        self,
        *,
        time_range: str,
        feed_types: list[str] | None,
        partial_failure: list[str],
    ) -> list[Any]:
        """Subscribe and drain for `window_seconds`, then return what arrived.

        Raises rather than returning empty when the subscription itself fails —
        the fan-out then degrades this source to `unverified`, which is the
        honest answer. Returning `[]` would publish a confident zero from a
        connection that never opened. Silence is told apart from a dead
        endpoint only when `window_seconds` is at least
        ``SILENCE_IS_BROKEN_SECONDS``, long enough to have seen a keep-alive:
        at the default 5 seconds both return `[]`.
        """
        try:
            import zmq  # noqa: PLC0415
            import zmq.asyncio  # noqa: PLC0415
        except ImportError as exc:  # pragma: no cover - dependency is declared
            raise RuntimeError(
                "pyzmq is required for the MISP ZeroMQ adapter; install the "
                "'zmq' extra."
            ) from exc

        from zmq.utils.monitor import parse_monitor_message  # noqa: PLC0415

        wanted = set(feed_types) if feed_types else set(self.topics)
        context = zmq.asyncio.Context.instance()
        socket = context.socket(zmq.SUB)
        # Subscribe to everything and filter in Python, exactly as MISP's own
        # sub.py does. Byte-prefix filtering at the socket would also drop the
        # keep-alive, and the keep-alive is how a quiet window is told apart
        # from a dead one.
        socket.setsockopt(zmq.SUBSCRIBE, b"")
        # Whoever is at the other end is the feed. A frame over the limit is
        # refused by the socket itself, before any of it is held here, and no
        # more than a few frames wait in the socket while this loop is busy
        # with one (see the limits above).
        socket.setsockopt(zmq.MAXMSGSIZE, MAX_FRAME_BYTES)
        socket.setsockopt(zmq.RCVHWM, MAX_QUEUED_FRAMES)
        # The socket refuses an over-size frame by closing the connection, and
        # says nothing of it to its reader: the window just went quiet, with
        # everything published afterwards missing and ``partial_failure`` empty.
        # Its monitor does say so, as a disconnect that no retry follows. Seen
        # on loopback with libzmq 4.3.5: a lost connection, a publisher that
        # restarts and a peer that is not ZeroMQ at all are each followed by a
        # retry in the same instant, and the over-size frame by nothing. Nor is
        # a handshake the publisher refuses, which is announced just before the
        # disconnect: a publisher that asks for a user name and password, or
        # for a key, was reported as an over-size frame until 2027-01-02.
        refusals = zmq.EVENT_HANDSHAKE_FAILED_PROTOCOL | zmq.EVENT_HANDSHAKE_FAILED_AUTH
        monitor = socket.get_monitor_socket(
            zmq.EVENT_DISCONNECTED | zmq.EVENT_CONNECT_RETRIED | refusals
        )
        raw: list[dict[str, Any]] = []
        held = 0
        saw_any_frame = False
        closed_for_good = False  # set by ``watch``
        handshake_refused = False  # set by ``watch``

        def take(frame: bytes) -> bool:
            """Keep what one frame carries. True when a limit ends the window."""
            nonlocal held, saw_any_frame
            saw_any_frame = True
            topic, payload = self._split_frame(frame)
            if topic is None or topic == KEEPALIVE_TOPIC or topic not in wanted:
                return False  # the keep-alive is liveness only; it carries no indicators
            for record in self._records_from(topic, payload):
                kept = _kept(record)
                if kept is None:
                    continue
                # Partial, and said: the window was cut short by count or by size.
                if len(raw) >= MAX_RECORDS:
                    partial_failure.append(
                        f"{self.name}: stopped at its limit of {MAX_RECORDS:,} records before "
                        "the window ended; what was published after them was not read"
                    )
                    return True
                size = _size(kept)
                if held + size > MAX_HELD_BYTES:
                    partial_failure.append(
                        f"{self.name}: stopped at its limit of {MAX_HELD_BYTES // 1024 ** 2} MiB of "
                        f"records, with {len(raw):,} read, before the window ended; what was "
                        "published after them was not read"
                    )
                    return True
                raw.append(kept)
                held += size
            return False

        async def watch() -> None:
            """Return once the connection has been closed and is not being reopened."""
            nonlocal closed_for_good, handshake_refused
            while True:
                event = parse_monitor_message(await monitor.recv_multipart())["event"]
                if event & refusals:
                    handshake_refused = True  # the disconnect is the next event
                if event != zmq.EVENT_DISCONNECTED:
                    continue
                closed_for_good = True
                try:
                    await asyncio.wait_for(monitor.recv_multipart(), timeout=_RECONNECT_GRACE_SECONDS)
                except asyncio.TimeoutError:
                    return
                # A retry was announced: the publisher went away, and the
                # socket is reconnecting as it does for any lost connection.
                closed_for_good = handshake_refused = False

        watching = asyncio.ensure_future(watch())
        receiving: asyncio.Future[bytes] | None = None
        try:
            socket.connect(self.endpoint)
            loop = asyncio.get_running_loop()
            deadline = loop.time() + self.window_seconds
            stopped = False
            while not stopped:
                remaining = deadline - loop.time()
                if remaining <= 0:
                    break
                receiving = asyncio.ensure_future(socket.recv())
                done, _ = await asyncio.wait(
                    {receiving, watching}, timeout=remaining, return_when=asyncio.FIRST_COMPLETED
                )
                if receiving not in done:
                    break  # the window is over, or the connection is closed for good
                stopped = take(receiving.result())

            if receiving is not None and not receiving.done():
                receiving.cancel()
            if closed_for_good and not watching.done():
                # The window ended inside the moment a reconnect is waited for.
                await asyncio.wait({watching}, timeout=_RECONNECT_GRACE_SECONDS)
            if watching.done():
                watching.result()  # a monitor that failed is an error, not a quiet window
                # What arrived before the connection closed has been read by
                # now: a frame that is waiting answers ``recv`` at once, so the
                # loop above took each one before it saw that the watch was
                # over. Worded as what was seen. ZeroMQ names a handshake that
                # failed; of any other close it gives no reason, and an
                # over-size frame is the cause this was tested with.
                partial_failure.append(
                    f"{self.name}: the publisher refused the connection, as it does when it asks for a "
                    "user name and password, which this adapter does not send; the window ended early, "
                    "and what was published after that was not read"
                    if handshake_refused else
                    f"{self.name}: the socket closed the connection and did not reconnect, as it does "
                    f"when it refuses a frame over its limit of {MAX_FRAME_BYTES // 1024 ** 2} MiB; the "
                    "window ended early, and what was published after that was not read"
                )
        finally:
            if receiving is not None:
                receiving.cancel()
            watching.cancel()
            await asyncio.gather(watching, return_exceptions=True)
            socket.disable_monitor()
            monitor.close(linger=0)
            socket.close(linger=0)

        # Not one frame — not even a keep-alive — over a window long enough to
        # have seen one. That is a subscription that is not receiving, not a
        # quiet MISP instance, so say so rather than reporting zero. A window
        # that ended early has given its own reason, which this must not hide.
        if (
            not saw_any_frame
            and not partial_failure
            and self.window_seconds >= SILENCE_IS_BROKEN_SECONDS
        ):
            raise UpstreamFormatError(
                f"{self.name}: no frames in {self.window_seconds}s, including no "
                f"'{KEEPALIVE_TOPIC}' keep-alive (published after ten seconds with "
                "nothing else) — the subscription is not receiving"
            )
        return raw

    @staticmethod
    def _split_frame(frame: bytes) -> tuple[str | None, dict[str, Any] | None]:
        """Split one frame into (topic, parsed JSON).

        MISP sends `<topic><space><json>` in a **single** frame. A malformed
        frame is skipped, not raised on: one bad message must not abort a
        window that also carried good ones.
        """
        # Split as bytes, which is the same place: no byte of a UTF-8 sequence is
        # a space. Decoding the whole frame first and splitting the text held a
        # large frame three times over (the bytes, the text, the text again).
        head, _, body = frame.partition(b" ")
        try:
            topic = head.decode("utf-8")
        except UnicodeDecodeError:
            logger.warning("MISP ZMQ: undecodable frame skipped")
            return None, None
        if not body:
            return None, None
        # ValueError covers a body that is not JSON, one that is not UTF-8 and
        # a number too long to read; RecursionError is what JSON nested a
        # hundred thousand deep raises, and it is not a ValueError: it used to
        # end the whole window.
        try:
            return topic, json.loads(body)
        except UnicodeDecodeError:
            logger.warning("MISP ZMQ: undecodable frame skipped")
            return None, None
        except (ValueError, RecursionError):
            logger.warning("MISP ZMQ: unparseable JSON on topic %r", topic[:64])
            return None, None

    def _records_from(self, topic: str, payload: dict[str, Any] | None) -> list[dict[str, Any]]:
        """Flatten a message into attribute dicts.

        `misp_json_attribute` carries one attribute; `misp_json` carries a whole
        published event whose `Event.Attribute` array holds many.
        """
        if not isinstance(payload, dict):
            return []
        if topic == "misp_json_attribute":
            attribute = payload.get("Attribute")
            return [attribute] if isinstance(attribute, dict) else []
        event = payload.get("Event")
        if not isinstance(event, dict):
            return []
        attributes = event.get("Attribute")
        return [a for a in attributes if isinstance(a, dict)] if isinstance(attributes, list) else []

    # ─── Normalisation ───────────────────────────────────────────────────────

    def _normalize(self, raw: Any) -> dict[str, Any] | None:
        """Map one MISP attribute to `ioc_network`, or None to skip.

        Two MISP-specific rules, both from the real field semantics rather than
        convenience:

        * ``to_ids`` is MISP's own flag for "this is actionable for detection",
          and it is a **string** ``"1"``/``"0"``, not a bool. An attribute with
          ``to_ids`` false is context, not an indicator, and is skipped —
          emitting it as a blockable IOC would misrepresent what MISP said.
        * ``deleted`` attributes are published on the same channel and must not
          be re-emitted as live indicators.
        """
        kept = _kept(raw)
        if kept is None:
            return None
        kind = _TYPE_MAP[kept["type"].lower()]
        ioc: dict[str, Any] = {
            "type": _address_type(kept["value"]) if kind == _ADDRESS else kind,
            "value": kept["value"],
            # MISP publishes no confidence score. "Medium" is the honest floor
            # for an analyst-curated, to_ids-flagged attribute — claiming High
            # would assert a judgement the feed never made.
            "confidence": "Medium",
            "source": self.name,
            "action": "alert",
        }
        if "comment" in kept:
            ioc["associated_threat"] = kept["comment"]
        if "category" in kept:
            ioc["tags"] = [kept["category"]]
        return ioc


def _address_type(value: str) -> str:
    """The type of an ``ip-src`` or ``ip-dst`` value, which MISP lets be any of three.

    An IPv6 address or a network in CIDR form was labelled IPv4 and dropped later
    for not matching its label. What is no address at all still is.
    """
    if "/" in value:
        return "CIDR_Range"
    try:
        return "IPv6" if ipaddress.ip_address(value).version == 6 else "IPv4"
    except ValueError:
        return "IPv4"


def _flag(value: Any) -> bool:
    """MISP's way of writing yes: the string ``"1"``, and at times a real true."""
    return isinstance(value, (str, int)) and str(value) in ("1", "True", "true")


def _short(value: Any, limit: int) -> str | None:
    """A piece of text cut to ``limit``; None for anything that is not text, or is empty."""
    return (value[:limit] or None) if isinstance(value, str) else None


def _kept(raw: Any) -> dict[str, Any] | None:
    """What of one MISP attribute an indicator is made from, or None when none is.

    This is all a window keeps of an attribute (``_collect``) and all
    ``_normalize`` reads, so the two cannot come apart; what it returns reads
    the same when it is passed through again. Every field is cut to a length,
    except the value: one that is too long, or is not text or a number, yields
    no indicator at all, because a clipped value is another indicator (R3).
    """
    if not isinstance(raw, dict):
        return None
    if _flag(raw.get("deleted", "0")) or not _flag(raw.get("to_ids", "0")):
        return None
    kind = raw.get("type")
    if not isinstance(kind, str) or kind.lower() not in _TYPE_MAP:
        return None
    value = raw.get("value") or raw.get("value1")
    # Composite types carry "value1|value2"; the network half is value1.
    if "|" in kind and raw.get("value1"):
        value = raw["value1"]
    if isinstance(value, bool) or not isinstance(value, (str, int, float)) or not value:
        return None
    value = str(value)
    if len(value) > _MAX_VALUE_CHARS:
        return None
    kept = {"type": kind[:_MAX_TYPE_CHARS], "to_ids": "1", "value": value}
    if comment := _short(raw.get("comment"), _MAX_COMMENT_CHARS):
        kept["comment"] = comment
    if category := _short(raw.get("category"), _MAX_CATEGORY_CHARS):
        kept["category"] = category
    return kept


def _size(kept: dict[str, Any]) -> int:
    """The bytes one kept attribute takes: the record and each of its texts."""
    return sys.getsizeof(kept) + sum(sys.getsizeof(text) for text in kept.values())


def parse_frames(frames: list[bytes]) -> list[dict[str, Any]]:
    """Parse raw frames to `ioc_network` dicts, with no socket involved.

    Exposed so the framing and normalisation can be tested against recorded
    bytes without a broker — the same reason the REST adapters are tested
    against cassettes rather than live endpoints.
    """
    adapter = MISPZMQAdapter(endpoint="tcp://recorded.invalid:50000")
    out: list[dict[str, Any]] = []
    seen = 0
    understood = 0
    for frame in frames:
        topic, payload = adapter._split_frame(frame)
        if topic is None or topic == KEEPALIVE_TOPIC:
            continue
        for record in adapter._records_from(topic, payload):
            seen += 1
            # "Understood" means the MISP attribute structure was recognised —
            # NOT that it was kept. An attribute with to_ids=0, or a file-hash
            # type with no ioc_network equivalent, was parsed correctly and then
            # legitimately filtered; counting only retained records here would
            # raise UpstreamFormatError on a batch of perfectly valid non-network
            # attributes, which is the false-alarm case guard_parsed's docstring
            # explicitly warns against.
            if isinstance(record, dict) and "type" in record:
                understood += 1
            if (ioc := adapter._normalize(record)) is not None:
                out.append(ioc)
    guard_parsed(
        source="MISP (ZeroMQ)",
        envelope_found=True,
        envelope_desc="ZeroMQ frames",
        items_seen=seen,
        items_understood=understood,
    )
    return out
