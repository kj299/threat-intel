"""Tests for the MISP ZeroMQ adapter (issue #162).

Frames are built to MISP's documented shape — `<topic><space><json>` in a single
frame, with the attribute payload from the official misp-book example — so the
parser is exercised against the real contract rather than one convenient to it.

No live network: the socket test publishes over an in-process `zmq.PUB` bound to
an ephemeral loopback port, which is the ZeroMQ analogue of the cassettes the
REST adapters use.
"""

from __future__ import annotations

import asyncio
import json

import pytest

from threat_intel_mcp.adapters.base import UpstreamFormatError
from threat_intel_mcp.normalize import finalize_iocs
from threat_intel_mcp.transports.misp_zmq import (
    KEEPALIVE_TOPIC,
    MISPZMQAdapter,
    parse_frames,
)

pytest.importorskip("zmq", reason="pyzmq is required for the MISP ZeroMQ adapter")

# Importing the submodule binds `zmq` too, so this one line gives both the
# constants (zmq.SUB/PUB) and zmq.asyncio.Context without rebinding the name.
import zmq.asyncio  # noqa: E402


def frame(topic: str, payload: dict) -> bytes:
    """Build a frame exactly as MISP does: one frame, split on the first space."""
    return f"{topic} {json.dumps(payload)}".encode()


# The attribute body is the example published in MISP's own misp-book, with the
# value changed so nothing here reads as a real indicator.
def attribute(**overrides) -> dict:
    base = {
        "to_ids": "1",
        "timestamp": 1505235275,
        "distribution": "5",
        "deleted": "0",
        "disable_correlation": "0",
        "event_id": "625",
        "category": "Network activity",
        "type": "domain",
        "value": "example-indicator.invalid",
        "comment": "",
        "batch_import": "0",
        "uuid": "59b8114b-1c80-4149-be3a-03e9c0a83832",
        "sharing_group_id": 0,
        "value1": "example-indicator.invalid",
        "value2": "",
        "id": "164363",
    }
    base.update(overrides)
    return base


# ─── Framing ─────────────────────────────────────────────────────────────────


def test_frame_is_split_on_the_first_space_not_multipart():
    """The detail most likely to be assumed wrong.

    MISP sends one frame with the topic and JSON separated by the first space
    (`tools/misp-zmq/sub.py`). A multipart reader — the natural guess — gets
    nothing. Same class of error as the ThreatFox comma-then-space dialect.
    """
    iocs = parse_frames([frame("misp_json_attribute", {"Attribute": attribute()})])
    assert [i["value"] for i in iocs] == ["example-indicator.invalid"]


def test_json_containing_spaces_survives_the_split():
    """`partition(" ")` must split once, not on every space — a comment field
    with spaces would otherwise truncate the payload."""
    attr = attribute(comment="seen in phishing kit")
    iocs = parse_frames([frame("misp_json_attribute", {"Attribute": attr})])
    assert iocs[0]["associated_threat"] == "seen in phishing kit"


def test_event_frame_yields_every_attribute():
    """`misp_json` carries a whole published event, not a single attribute."""
    event = {
        "Event": {
            "id": "625",
            "info": "campaign",
            "Attribute": [
                attribute(value="a.invalid", value1="a.invalid"),
                attribute(type="ip-dst", value="198.18.0.1", value1="198.18.0.1"),
            ],
        }
    }
    iocs = parse_frames([frame("misp_json", event)])
    assert {i["type"] for i in iocs} == {"Domain", "IPv4"}


@pytest.mark.parametrize(
    ("kind", "value", "kept"),
    [
        ("ip-dst", "198.51.100.7", ("IPv4", "198.51.100.7")),
        ("ip-dst", "2001:db8::7", ("IPv6", "2001:db8::7")),
        ("ip-src|port", "2001:db8::7|443", ("IPv6", "2001:db8::7")),
        ("ip-src", "198.51.100.0/24", ("CIDR_Range", "198.51.100.0/24")),
        ("ip-src", "2001:db8::/32", ("CIDR_Range", "2001:db8::/32")),
        ("ip-src", "not-an-address", None),
    ],
)
def test_an_address_attribute_is_labelled_by_its_value(kind, value, kept):
    """REGRESSION: MISP accepts IPv4, IPv6 and CIDR form in `ip-src` and `ip-dst`
    (its AttributeValidationTool.php). All were labelled IPv4, and finalize_iocs,
    which `fetch` ends with, drops a value that does not match its label."""
    attr = attribute(type=kind, value=value, value1=value.split("|")[0])
    iocs = finalize_iocs(parse_frames([frame("misp_json_attribute", {"Attribute": attr})]))
    assert [(i["type"], i["value"]) for i in iocs] == ([kept] if kept else [])


@pytest.mark.parametrize(
    "bad",
    [b"misp_json_attribute {not json", b"\xff\xfe binary", b"no_space_at_all", b""],
)
def test_malformed_frames_are_skipped_not_raised(bad: bytes):
    """One bad frame must not abort a window that also carried good ones."""
    good = frame("misp_json_attribute", {"Attribute": attribute()})
    assert len(parse_frames([bad, good])) == 1


# ─── MISP field semantics ────────────────────────────────────────────────────


def test_to_ids_false_is_context_not_an_indicator():
    """`to_ids` is MISP's own "actionable for detection" flag. Emitting a
    to_ids=0 attribute as a blockable IOC would misrepresent what MISP said."""
    frames = [frame("misp_json_attribute", {"Attribute": attribute(to_ids="0")})]
    assert parse_frames(frames) == []


def test_to_ids_is_read_as_a_string_not_a_bool():
    """MISP publishes `"1"`/`"0"` as strings. A truthiness check on the raw value
    would treat the string "0" as True and emit every non-actionable attribute."""
    assert parse_frames([frame("misp_json_attribute", {"Attribute": attribute(to_ids="0")})]) == []
    assert len(parse_frames([frame("misp_json_attribute", {"Attribute": attribute(to_ids="1")})])) == 1


def test_deleted_attributes_are_not_re_emitted():
    frames = [frame("misp_json_attribute", {"Attribute": attribute(deleted="1")})]
    assert parse_frames(frames) == []


def test_non_network_types_are_skipped_not_guessed():
    """MISP has ~100 attribute types; most have no `ioc_network` equivalent.
    An unmapped type is skipped rather than coerced into one that fits."""
    frames = [
        frame("misp_json_attribute", {"Attribute": attribute(type="md5", value="d41d8c" * 5)})
    ]
    assert parse_frames(frames) == []


def test_confidence_is_not_inflated():
    """MISP publishes no confidence score. Claiming High would assert a
    judgement the feed never made."""
    iocs = parse_frames([frame("misp_json_attribute", {"Attribute": attribute()})])
    assert iocs[0]["confidence"] == "Medium"


# ─── The empty-parse distinction (#106) ──────────────────────────────────────


def test_all_attributes_filtered_returns_zero_without_error():
    """The false-alarm case `guard_parsed` exists to avoid.

    A batch of nothing but file hashes, or nothing but to_ids=0 context, was
    parsed correctly and legitimately retained nothing. Counting only *retained*
    records as understood would raise here — which is why the adapter counts
    recognised attribute structures instead.
    """
    frames = [
        frame("misp_json_attribute", {"Attribute": attribute(type="md5", value="abc")}),
        frame("misp_json_attribute", {"Attribute": attribute(to_ids="0")}),
    ]
    assert parse_frames(frames) == []


def test_unrecognisable_attribute_structures_raise():
    """Items present, none understood — the real format break."""
    frames = [
        frame("misp_json_attribute", {"Attribute": {"unexpected": "shape"}}),
        frame("misp_json_attribute", {"Attribute": {"also": "wrong"}}),
    ]
    with pytest.raises(UpstreamFormatError):
        parse_frames(frames)


def test_no_frames_at_all_is_not_an_error():
    """A genuinely quiet window is a valid `0`, not a failure."""
    assert parse_frames([]) == []


def test_keepalive_alone_is_a_quiet_window_not_a_break():
    """`misp_json_self` proves the subscription is live while carrying no
    indicators — the signal that separates "connected, quiet" from "dead"."""
    assert parse_frames([frame(KEEPALIVE_TOPIC, {"status": "ok", "uptime": 3600})]) == []


# ─── Endpoint policy ─────────────────────────────────────────────────────────


def test_no_default_endpoint_is_committed():
    """Bring-your-own-endpoint. MISP's own default is localhost-only; baking it
    in would be a guess about someone else's deployment."""
    with pytest.raises(ValueError, match="requires an endpoint"):
        MISPZMQAdapter(endpoint="")


def test_adapter_declares_no_credential_protocol():
    """This adapter proves the transport, not the credential path.

    The adapter sends no user name or password, which MISP can be set to ask
    for, so `protocol` deliberately does not name a
    bundle in `vault/protocols.py`. If that ever changes, this test should fail
    and make someone think about it.
    """
    from threat_intel_mcp.vault.protocols import PROTOCOL_CREDENTIALS

    assert MISPZMQAdapter(endpoint="tcp://x.invalid:1").protocol == "zmq"
    assert "zmq" not in PROTOCOL_CREDENTIALS


# ─── Over a real socket, in-process ──────────────────────────────────────────


@pytest.mark.asyncio
async def test_fetch_over_a_real_zmq_socket():
    """End to end against an in-process PUB — the ZeroMQ analogue of a cassette.

    Proves the whole `ProtocolAdapter` path works against a live socket: this is
    the first concrete subclass, and a base class with no implementation is a
    design sketch.
    """
    context = zmq.asyncio.Context.instance()
    publisher = context.socket(zmq.PUB)
    port = publisher.bind_to_random_port("tcp://127.0.0.1")
    adapter = MISPZMQAdapter(endpoint=f"tcp://127.0.0.1:{port}", window_seconds=2.0)

    async def publish() -> None:
        # PUB/SUB drops messages sent before the subscriber attaches; a short
        # settle is the standard ZeroMQ handling, not a flake workaround.
        await asyncio.sleep(0.4)
        for _ in range(3):
            await publisher.send(frame("misp_json_attribute", {"Attribute": attribute()}))
            await publisher.send(frame(KEEPALIVE_TOPIC, {"status": "ok"}))
            await asyncio.sleep(0.1)

    try:
        task = asyncio.create_task(publish())
        result = await adapter.fetch(time_range="7d")
        await task
    finally:
        publisher.close(linger=0)

    assert result.source == "MISP (ZeroMQ)"
    assert result.record_count >= 1
    assert result.iocs[0]["type"] == "Domain"
    # Deduplication is the base class's job; three identical attributes collapse.
    assert result.record_count == 1


@pytest.mark.asyncio
async def test_quiet_window_returns_zero_without_raising():
    """Nothing published: a valid empty result, not a failure.

    The keep-alive escalation only applies to windows long enough to have seen
    one (`SILENCE_IS_BROKEN_SECONDS`), so a short quiet window stays a plain zero.
    """
    context = zmq.asyncio.Context.instance()
    publisher = context.socket(zmq.PUB)
    port = publisher.bind_to_random_port("tcp://127.0.0.1")
    adapter = MISPZMQAdapter(endpoint=f"tcp://127.0.0.1:{port}", window_seconds=0.5)
    try:
        result = await adapter.fetch(time_range="7d")
    finally:
        publisher.close(linger=0)
    assert result.record_count == 0
    assert result.partial_failure == []


# ─── Bounds on what one publisher can make this process hold (2027-01-01) ────
#
# Nothing proves to the adapter who is at the other end: whoever can reach the
# endpoint's other side is the feed. A frame of deeply nested JSON raised RecursionError,
# which is not the error the parser caught, so one frame ended the window; the
# socket took a frame of any size; and a window kept every record it was sent.


def test_a_deeply_nested_frame_is_skipped_like_any_other_bad_frame():
    nested = b"misp_json_attribute " + b"[" * 100_000 + b"]" * 100_000
    good = frame("misp_json_attribute", {"Attribute": attribute()})

    assert len(parse_frames([nested, good])) == 1


def test_a_frame_with_a_number_too_long_to_read_is_skipped():
    digits = b"misp_json_attribute {\"Attribute\": " + b"9" * 10_000 + b"}"
    good = frame("misp_json_attribute", {"Attribute": attribute()})

    assert len(parse_frames([digits, good])) == 1


async def _publish_once(adapter_kwargs: dict, frames: list[bytes]):
    context = zmq.asyncio.Context.instance()
    publisher = context.socket(zmq.PUB)
    port = publisher.bind_to_random_port("tcp://127.0.0.1")
    adapter = MISPZMQAdapter(endpoint=f"tcp://127.0.0.1:{port}", **adapter_kwargs)

    async def publish() -> None:
        await asyncio.sleep(0.4)  # PUB/SUB drops what is sent before the subscriber attaches
        for item in frames:
            await publisher.send(item)
            await asyncio.sleep(0.05)

    try:
        task = asyncio.create_task(publish())
        result = await adapter.fetch(time_range="7d")
        await task
    finally:
        publisher.close(linger=0)
    return result


@pytest.mark.asyncio
async def test_a_frame_over_the_size_limit_is_not_received(monkeypatch):
    from threat_intel_mcp.transports import misp_zmq

    monkeypatch.setattr(misp_zmq, "MAX_FRAME_BYTES", 4096, raising=False)
    big = frame("misp_json_attribute", {"Attribute": attribute(comment="x" * 20_000)})

    result = await _publish_once({"window_seconds": 1.2}, [big])

    assert result.record_count == 0


def _named(n: int) -> bytes:
    return frame("misp_json_attribute", {"Attribute": attribute(value=f"host-{n}.example.invalid")})


@pytest.mark.asyncio
async def test_a_frame_over_the_size_limit_ends_the_window_and_the_result_says_so(monkeypatch):
    """REGRESSION: the socket refuses an over-size frame by closing the
    connection, and ZeroMQ does not reconnect after that. The window went
    quiet: one record, ``partial_failure`` empty, and twenty frames published
    over the next ten seconds never seen. The reader cannot get them back, so
    it says what happened and stops waiting."""
    from threat_intel_mcp.transports import misp_zmq

    monkeypatch.setattr(misp_zmq, "MAX_FRAME_BYTES", 4096, raising=False)
    big = frame("misp_json_attribute", {"Attribute": attribute(comment="x" * 20_000)})
    loop = asyncio.get_running_loop()
    started = loop.time()

    result = await _publish_once({"window_seconds": 6.0}, [_named(1), big, _named(2), _named(3)])

    assert [ioc["value"] for ioc in result.iocs] == ["host-1.example.invalid"], "what came before it is kept"
    [note] = result.partial_failure
    assert "closed the connection and did not reconnect" in note
    assert "refuses a frame over its limit of 0 MiB" in note
    assert "ended early" in note and "not read" in note
    assert loop.time() - started < 4.0, "a window that can receive nothing more is not waited out"


@pytest.mark.asyncio
async def test_a_publisher_that_goes_away_and_comes_back_is_not_called_a_refused_frame():
    """Non-vacuity for the test above. A lost connection closes it too, and
    ZeroMQ reconnects: the window goes on, and nothing is said of a frame."""
    context = zmq.asyncio.Context.instance()
    publisher = context.socket(zmq.PUB)
    port = publisher.bind_to_random_port("tcp://127.0.0.1")
    adapter = MISPZMQAdapter(endpoint=f"tcp://127.0.0.1:{port}", window_seconds=3.0)
    sockets = [publisher]

    async def publish() -> None:
        await asyncio.sleep(0.4)
        await sockets[0].send(_named(1))
        await asyncio.sleep(0.2)
        sockets[0].close(linger=0)
        await asyncio.sleep(0.2)
        again = context.socket(zmq.PUB)
        again.bind(f"tcp://127.0.0.1:{port}")
        sockets[0] = again
        await asyncio.sleep(1.0)  # the subscriber retries every 100 ms, then subscribes again
        await again.send(_named(2))

    try:
        task = asyncio.create_task(publish())
        result = await adapter.fetch(time_range="7d")
        await task
    finally:
        sockets[0].close(linger=0)

    assert sorted(ioc["value"] for ioc in result.iocs) == ["host-1.example.invalid", "host-2.example.invalid"]
    assert result.partial_failure == []


@pytest.mark.asyncio
async def test_a_peer_that_is_not_zeromq_is_not_called_a_refused_frame_either():
    """The other disconnect that must not be mistaken for it. A peer that
    fails the handshake is closed and retried, over and over: that is a window
    in which nothing arrived, as before, and no frame was refused."""
    async def not_zeromq(reader, writer):
        writer.write(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n" * 4)
        await writer.drain()
        await asyncio.sleep(0.5)
        writer.close()

    server = await asyncio.start_server(not_zeromq, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    try:
        result = await MISPZMQAdapter(endpoint=f"tcp://127.0.0.1:{port}", window_seconds=2.0).fetch(time_range="7d")
    finally:
        server.close()
        await server.wait_closed()

    assert result.record_count == 0 and result.partial_failure == []


@pytest.mark.asyncio
@pytest.mark.parametrize("window", [5.0, 60.0])
async def test_a_publisher_that_asks_for_a_password_is_named_as_that(window):
    """REGRESSION: with `ZeroMQ_username` set, MISP's publisher runs ZeroMQ's
    PLAIN check and refuses this adapter, which sends none. That was reported as
    a frame over the size limit. At 60 seconds, a window in which silence counts
    as a broken subscription, the reason must not be lost to that message."""
    context = zmq.asyncio.Context.instance()
    publisher = context.socket(zmq.PUB)
    publisher.plain_server = True
    port = publisher.bind_to_random_port("tcp://127.0.0.1")
    adapter = MISPZMQAdapter(endpoint=f"tcp://127.0.0.1:{port}", window_seconds=window)
    try:
        result = await asyncio.wait_for(adapter.fetch(time_range="7d"), timeout=4.0)
    finally:
        publisher.close(linger=0)

    assert result.record_count == 0
    [note] = result.partial_failure
    assert "refused the connection" in note and "user name and password" in note
    assert "limit" not in note


@pytest.mark.asyncio
async def test_a_window_long_enough_for_a_keep_alive_that_hears_nothing_fails(monkeypatch):
    """MISP publishes a keep-alive after ten idle seconds, so a longer silence is
    a subscription that is not receiving. The wait was 61 seconds, from a
    keep-alive believed to come once a minute: a 30-second window said zero."""
    from threat_intel_mcp.transports import misp_zmq

    assert 10 < misp_zmq.SILENCE_IS_BROKEN_SECONDS <= 30
    monkeypatch.setattr(misp_zmq, "SILENCE_IS_BROKEN_SECONDS", 0.5)
    context = zmq.asyncio.Context.instance()
    publisher = context.socket(zmq.PUB)
    port = publisher.bind_to_random_port("tcp://127.0.0.1")
    try:
        with pytest.raises(UpstreamFormatError, match="not receiving"):
            await MISPZMQAdapter(endpoint=f"tcp://127.0.0.1:{port}", window_seconds=0.5).fetch()
    finally:
        publisher.close(linger=0)


@pytest.mark.asyncio
async def test_a_window_keeps_only_what_an_indicator_is_made_from():
    """REGRESSION: forty frames under the frame limit, each one attribute with
    a 15 MiB comment, left 600 MiB held: the window kept every attribute whole
    and ``_normalize`` then read 200 characters of each comment."""
    context = zmq.asyncio.Context.instance()
    publisher = context.socket(zmq.PUB)
    port = publisher.bind_to_random_port("tcp://127.0.0.1")
    adapter = MISPZMQAdapter(endpoint=f"tcp://127.0.0.1:{port}", window_seconds=1.5)
    frames = [
        frame("misp_json_attribute", {"Attribute": attribute(
            value=f"host-{n}.example.invalid", comment="c" * 300_000, uuid="u" * 100_000, extra=["e" * 1000] * 100,
        )})
        for n in range(6)
    ]

    async def publish() -> None:
        await asyncio.sleep(0.4)
        for item in frames:
            await publisher.send(item)
            await asyncio.sleep(0.05)

    try:
        task = asyncio.create_task(publish())
        raw = await adapter._collect(time_range="7d", feed_types=None, partial_failure=[])
        await task
    finally:
        publisher.close(linger=0)

    assert len(raw) == 6
    held = sum(len(json.dumps(record)) for record in raw)
    assert held < 6 * 600, f"{held:,} characters kept of six attributes"
    # And what is kept is what the indicator needs, no more.
    [ioc] = [adapter._normalize(record) for record in raw[:1]]
    assert ioc["value"] == "host-0.example.invalid" and ioc["associated_threat"] == "c" * 200
    assert ioc["tags"] == ["Network activity"]


@pytest.mark.asyncio
async def test_a_window_stops_at_its_size_limit_and_says_so(monkeypatch):
    from threat_intel_mcp.transports import misp_zmq

    monkeypatch.setattr(misp_zmq, "MAX_HELD_BYTES", 4000, raising=False)
    event = {"Event": {"Attribute": [attribute(value=f"host-{n}.example.invalid") for n in range(50)]}}

    result = await _publish_once({"window_seconds": 1.2}, [frame("misp_json", event)] * 2)

    assert 0 < result.record_count < 50
    [note] = result.partial_failure
    assert "MiB of records" in note and f"with {result.record_count:,} read" in note


@pytest.mark.asyncio
async def test_the_socket_is_told_both_of_its_limits(monkeypatch):
    """How many frames ZeroMQ queues for a busy reader is its own setting, with
    a default of 1,000: at the frame limit that is 16 GB held on the reader's
    behalf, whatever the reader itself keeps."""
    from threat_intel_mcp.transports import misp_zmq

    seen = {}
    real = zmq.asyncio.Socket.setsockopt

    def spy(self, option, value):
        if self.type == zmq.SUB:
            seen[option] = value
        return real(self, option, value)

    monkeypatch.setattr(zmq.asyncio.Socket, "setsockopt", spy)

    await _publish_once({"window_seconds": 0.6}, [])

    assert seen[zmq.MAXMSGSIZE] == misp_zmq.MAX_FRAME_BYTES == 16 * 1024 * 1024
    assert seen[zmq.RCVHWM] == misp_zmq.MAX_QUEUED_FRAMES <= 8


def test_a_value_too_long_to_keep_is_left_out_and_never_clipped():
    """A clipped value is another indicator (R3)."""
    from threat_intel_mcp.transports import misp_zmq

    long = "a" * (misp_zmq._MAX_VALUE_CHARS + 1) + ".example.invalid"
    frames = [
        frame("misp_json_attribute", {"Attribute": attribute(type="url", value="https://" + long, value1="https://" + long)}),
        frame("misp_json_attribute", {"Attribute": attribute()}),
    ]

    assert [ioc["value"] for ioc in parse_frames(frames)] == ["example-indicator.invalid"]


@pytest.mark.parametrize("value", [["198.18.0.1"], {"ip": "198.18.0.1"}, True])
def test_a_value_that_is_not_text_is_no_indicator(value):
    frames = [frame("misp_json_attribute", {"Attribute": attribute(type="user-agent", value=value, value1="")})]

    assert parse_frames(frames) == []


def test_what_is_kept_of_an_attribute_reads_the_same_when_kept_again():
    from threat_intel_mcp.transports import misp_zmq

    original = attribute(type="ip-dst|port", value="198.18.0.1|443", value1="198.18.0.1", value2="443",
                         comment="c" * 500, category="Network activity")
    kept = misp_zmq._kept(original)

    assert kept == {"type": "ip-dst|port", "to_ids": "1", "value": "198.18.0.1",
                    "comment": "c" * 200, "category": "Network activity"}
    assert misp_zmq._kept(kept) == kept
    adapter = MISPZMQAdapter(endpoint="tcp://recorded.invalid:50000")
    assert adapter._normalize(kept) == adapter._normalize(original)
    # A comment or a category that is not text is left out, and the indicator stays.
    assert misp_zmq._kept({**original, "comment": 7, "category": ["x"]}) == {
        "type": "ip-dst|port", "to_ids": "1", "value": "198.18.0.1"
    }
    # And what is not an attribute at all is no indicator.
    assert misp_zmq._kept("not an attribute") is None and misp_zmq._kept(None) is None


@pytest.mark.asyncio
async def test_a_frame_refused_as_the_window_ends_is_still_reported(monkeypatch):
    """The refusal is known a moment after the connection closes: the time a
    reconnect would take to be announced. A window that ended inside that
    moment returned before the answer was in, with no note at all. The moment
    is made long here, so that the window always ends inside it."""
    from threat_intel_mcp.transports import misp_zmq

    monkeypatch.setattr(misp_zmq, "MAX_FRAME_BYTES", 4096, raising=False)
    monkeypatch.setattr(misp_zmq, "_RECONNECT_GRACE_SECONDS", 2.0)
    big = frame("misp_json_attribute", {"Attribute": attribute(comment="x" * 20_000)})

    result = await _publish_once({"window_seconds": 1.5}, [_named(1), big])

    assert [ioc["value"] for ioc in result.iocs] == ["host-1.example.invalid"]
    [note] = result.partial_failure
    assert "closed the connection and did not reconnect" in note


@pytest.mark.parametrize(
    ("body", "logged"),
    [
        (b'{"Attribute": {"value": "\xff\xfe"}}', "undecodable frame skipped"),
        (b"{not json", "unparseable JSON on topic 'misp_json_attribute'"),
    ],
    ids=["not-utf-8", "not-json"],
)
def test_a_frame_whose_body_cannot_be_read_is_skipped_and_the_log_says_which(body, logged, caplog):
    """The frame is split as bytes and its body is read as bytes, so a body
    that is not UTF-8 is found by the JSON reader and no longer by a decode of
    the whole frame. Either way it is one bad frame, and the window goes on."""
    with caplog.at_level("WARNING", logger="threat_intel_mcp.transports.misp_zmq"):
        assert MISPZMQAdapter._split_frame(b"misp_json_attribute " + body) == (None, None)

    assert [record.getMessage() for record in caplog.records] == [f"MISP ZMQ: {logged}"]


@pytest.mark.asyncio
async def test_a_frame_under_the_size_limit_is_received(monkeypatch):
    """Non-vacuity for the test above: the same frame, under the limit."""
    from threat_intel_mcp.transports import misp_zmq

    monkeypatch.setattr(misp_zmq, "MAX_FRAME_BYTES", 64 * 1024, raising=False)
    big = frame("misp_json_attribute", {"Attribute": attribute(comment="x" * 20_000)})

    result = await _publish_once({"window_seconds": 1.2}, [big])

    assert result.record_count == 1


@pytest.mark.asyncio
async def test_a_window_stops_at_its_record_limit_and_says_so(monkeypatch):
    from threat_intel_mcp.transports import misp_zmq

    monkeypatch.setattr(misp_zmq, "MAX_RECORDS", 5, raising=False)
    event = {"Event": {"Attribute": [attribute(value=f"host-{n}.example.invalid") for n in range(50)]}}

    result = await _publish_once({"window_seconds": 1.2}, [frame("misp_json", event)] * 3)

    assert result.record_count == 5
    [note] = result.partial_failure
    assert "limit of 5 records" in note


def test_a_topic_is_logged_as_a_repr_and_cut():
    """The topic is the publisher's text and the line is a WARNING. Written as
    it came, a topic with a line break in it started a log line of its own, and
    there was no end to how long it could be."""
    import logging

    records: list[logging.LogRecord] = []

    class _Keep(logging.Handler):
        def emit(self, record: logging.LogRecord) -> None:
            records.append(record)

    logger = logging.getLogger("threat_intel_mcp.transports.misp_zmq")
    handler = _Keep(level=logging.WARNING)
    logger.addHandler(handler)
    try:
        topic = "misp_json\n::error::forged" + "A" * 500
        assert MISPZMQAdapter._split_frame(topic.encode() + b" {not json") == (None, None)
    finally:
        logger.removeHandler(handler)

    [line] = [record.getMessage() for record in records]
    assert "\n" not in line and "\\n::error::forged" in line
    assert line.count("A") == 64 - len("misp_json\n::error::forged")
