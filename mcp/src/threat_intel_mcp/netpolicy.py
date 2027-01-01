"""Egress allowlist for adapter HTTP clients.

A compromised or buggy adapter should not be able to make outbound requests to
arbitrary hosts — that is the exfiltration path an attacker would use to ship
stolen credentials or scraped data off the box. This module provides an httpx
``request`` event hook that rejects any request whose host is not in an explicit
per-adapter allowlist, before the request leaves the process.

Each adapter declares the hosts it legitimately talks to and installs the hook
on its client. A host is allowed over https on port 443 and nothing else; an
API on another port is allowed as a ``(host, port)`` pair. The guard runs on every hop, so an adapter that follows a
redirect (OpenPhish, whose feed URL 30x's to its GitHub mirror) or falls back to a
mirror (CISA KEV, to the official cisagov/kev-data repository) must allowlist each
host it may land on, and so must a feed of the operator's own (``custom/``) whose
sign-in address is on another host. Every other adapter talks to one host and
allows one. This is the application-level half of the issue #1 security checklist's
"egress allowlist"; a network/proxy-level allowlist remains recommended in
production as defence in depth.
"""

from __future__ import annotations

import logging
from collections.abc import Callable, Coroutine, Iterable
from typing import Any

import httpx

logger = logging.getLogger(__name__)


class EgressNotAllowedError(RuntimeError):
    """Raised when an adapter attempts a request to a non-allowlisted host."""


# An allowed destination: a host, which means that host over https on port 443,
# or a ``(host, port)`` pair for an API that listens elsewhere.
Destination = str | tuple[str, int]

_HTTPS_PORT = 443
# The longest a DNS name is; more of a blocked host than that is not logged.
_MAX_LOGGED_HOST = 253


def _normalise(host: str) -> str:
    return host.strip().lower().rstrip(".")


def make_egress_guard(
    allowed_hosts: Iterable[Destination],
) -> Callable[[httpx.Request], Coroutine[Any, Any, None]]:
    """Return an async httpx request hook enforcing the allowlist.

    A request passes when it is https and goes to an allowed host on that host's
    allowed port. The host alone used to decide it. A feed that names its own
    next page could then name ``http://`` on its own host and have the request,
    key and all, sent in the clear, and any port of an allowed host was as good
    as the one the feed is served on. Every built-in feed is https on the
    default port, so a plain host name allows exactly that. An operator's own
    feed may be on another port, and ``custom/`` passes the pair.
    """
    allowed = frozenset(
        (_normalise(entry), _HTTPS_PORT) if isinstance(entry, str) else (_normalise(entry[0]), int(entry[1]))
        for entry in allowed_hosts
    )
    names = sorted({host if port == _HTTPS_PORT else f"{host}:{port}" for host, port in allowed})

    async def _guard(request: httpx.Request) -> None:
        url = request.url
        host = _normalise(url.host)
        # What a refusal says is this package's words and its own allowlist,
        # and nothing of the address. Not the query, which may carry a key; and
        # not the host or the scheme either, which whoever sent the redirect or
        # the ``next`` link chose: the message is repeated into the fan-out's
        # row and a WARNING line (``audit.safe_reason``), where an agent reads
        # it, and a host name can be written as an instruction. Where the
        # request was going is logged at DEBUG, as a repr cut to a length.
        if url.scheme != "https":
            logger.debug("egress blocked: scheme=%r host=%r", url.scheme[:16], host[:_MAX_LOGGED_HOST])
            over = "http" if url.scheme == "http" else "a scheme other than https"
            raise EgressNotAllowedError(f"Blocked outbound request over {over}: only https is allowed.")
        # httpx gives no port when it is the scheme's own, which is not the
        # same as port 0: ``url.port or 443`` read ``https://host:0/`` as the
        # default port and let it through.
        port = _HTTPS_PORT if url.port is None else url.port
        if port == 0 or (host, port) not in allowed:
            logger.debug("egress blocked: host=%r port=%r", host[:_MAX_LOGGED_HOST], url.port)
            raise EgressNotAllowedError(
                "Blocked outbound request to a host or port that is not on this feed's allowlist. "
                f"Allowed hosts: {names}."
            )

    return _guard


def egress_event_hooks(
    *allowed_hosts: Destination,
) -> dict[str, list[Callable[[httpx.Request], Coroutine[Any, Any, None]]]]:
    """Build an httpx ``event_hooks`` dict that allowlists ``allowed_hosts``.

    Usage::

        httpx.AsyncClient(..., event_hooks=egress_event_hooks("api.example.com"))
    """
    return {"request": [make_egress_guard(set(allowed_hosts))]}
