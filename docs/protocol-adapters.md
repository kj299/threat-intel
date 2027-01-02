# Protocol Adapters (gRPC / MQTT / WebSocket / GraphQL)

Phase 3 of [issue #1](https://github.com/kj299/threat-intel/issues/1) adds secure
credential storage and an adapter abstraction for non-REST intel transports, so
the MCP server is "ready for diverse integrations" without changing how the
shipped REST feeds work.

## What ships, and what does not

**Ships (real, tested):**

- **Credential bundles** — typed, validated multi-field credentials for each
  protocol, retrieved through the same `CredentialProvider` used everywhere
  (environment variables in dev, HashiCorp Vault in production). No new secret
  store is introduced. See `mcp/src/threat_intel_mcp/vault/protocols.py`.
- **`ProtocolAdapter` base** — an abstract `SourceAdapter` that standardises
  timing, schema validation, deduplication, and `FetchResult` assembly. A
  concrete feed implements only `_collect` (pull raw records over the transport)
  and `_normalize` (map a raw record to an `ioc_network` dict). A
  `ProtocolAdapter` drops straight into the existing concurrent fan-out and gets
  the same circuit-breaker / retry treatment as the REST adapters. See
  `mcp/src/threat_intel_mcp/transports/base.py`.

**Does not ship (by design):**

- **No hardcoded endpoint.** A concrete adapter is configured entirely from
  operator-supplied values. Building against an invented endpoint or a made-up
  response schema would violate this repo's no-fabrication rule.
- **No protocol client dependencies by default.** `gql`, `websockets`,
  `paho-mqtt`, and `grpcio` are *not* dependencies of `threat-intel-mcp`. A
  concrete adapter adds the single library it needs as an optional extra —
  `pyzmq` arrived this way with the MISP adapter.

**Ships as of #162 — one concrete adapter, and what it does and does not prove:**

- **`MISPZMQAdapter`** (`mcp/src/threat_intel_mcp/transports/misp_zmq.py`) is the
  first real subclass. It subscribes to MISP's ZeroMQ pub-sub for a bounded window
  and parses the single-frame `topic<space>json` framing, verified against MISP's
  own `tools/misp-zmq/sub.py` rather than assumed. The endpoint is
  operator-supplied; MISP's default is localhost-only and is deliberately not
  committed. Because nothing proves who is at the other end, what one window may take in is bounded (a frame, the frames queued for the reader, the records and the bytes kept: the `MAX_*` constants in `misp_zmq.py`), and a window cut short by a limit says so in `partial_failure`.
- **It proves the transport abstraction, not the credential path.** The adapter
  sends no credentials, so it loads no bundle from `vault/protocols.py`. MISP asks
  for a user name and password only when they are set (ZeroMQ PLAIN, which does not
  encrypt); it then refuses this adapter, which says so in `partial_failure`. The gRPC / MQTT / WebSocket / GraphQL
  credential bundles remain tested in isolation and **unexercised by any live
  feed**. A merged ZeroMQ adapter is not evidence that the credential path works.
- Whether a bounded window is the right collection model for a bursty publisher
  is an open, evidence-gated question: #167.

## Where credentials live

Each protocol feed picks an `adapter` name (e.g. `chronicle_grpc`) and stores its
fields under that name, following the existing `CredentialProvider` convention:

| Mode | Path |
|------|------|
| Env (dev) | `{ADAPTER}_{KEY}` — e.g. `CHRONICLE_GRPC_TARGET` |
| Vault (prod) | `{mount}/data/{adapter}/{key}` — e.g. `secret/data/chronicle_grpc/target` |

Fields per protocol (required in **bold**). Each value is handed out without the white space around it and must be one line, except PEM material (a value that holds a `-----BEGIN` marker), which keeps its line breaks:

| Protocol | Fields |
|----------|--------|
| `graphql` | **`endpoint`**, `token`, `auth_header` (default `Authorization`), `auth_scheme` (default `Bearer`) |
| `websocket` | **`url`**, `token`, `auth_header`, `auth_scheme`, `subprotocol` |
| `mqtt` | **`host`**, `port` (default `8883`), `topic` (default `#`), `username`, `password`, `tls` (default `true`) |
| `grpc` | **`target`** (`host:port`), `root_cert` (CA PEM), `client_cert` + `client_key` (mTLS pair — both or neither), `use_tls` (default `true`) |

Credential errors name the *missing field*, never a retrieved value, and a bundle leaves its secret field (`token`, `password`, `client_key`) out of its `repr`, so a bundle in a log line or an assertion message does not print it.

## Worked example: a GraphQL intel feed

```python
from threat_intel_mcp.transports.base import ProtocolAdapter
from threat_intel_mcp.vault.protocols import GraphQLCredentials
# from gql import Client, gql                      # operator adds this dependency
# from gql.transport.aiohttp import AIOHTTPTransport

class MyGraphQLFeed(ProtocolAdapter):
    name = "Acme Intel (GraphQL)"
    tier = 2
    protocol = "graphql"

    def __init__(self, credentials):
        # Pulls endpoint/token from env or Vault under adapter name "acme_graphql".
        self._creds = GraphQLCredentials.from_provider(credentials, "acme_graphql")

    async def _collect(self, *, time_range, feed_types, partial_failure):
        # Open the operator's real endpoint and run the operator's real query.
        # Append a note to `partial_failure` for anything the window could not cover.
        # headers = {self._creds.auth_header: f"{self._creds.auth_scheme} {self._creds.token}"}
        # transport = AIOHTTPTransport(url=self._creds.endpoint, headers=headers)
        # async with Client(transport=transport) as session:
        #     # parse_time_range (adapters/base.py) reads "24h", "3w" or "6mo".
        #     since = (datetime.now(timezone.utc) - parse_time_range(time_range)).isoformat()
        #     data = await session.execute(gql(MY_QUERY), {"since": since})
        # return data["indicators"]
        ...

    def _normalize(self, raw):
        # Map ONE record from this feed's real response shape to ioc_network.
        if raw.get("kind") != "ipv4":
            return None
        return {
            "type": "IPv4",
            "value": raw["value"],
            "confidence": raw.get("confidence", "Medium"),
            "source": self.name,
        }
```

Register it like any other source (see `mcp/README.md` → Step-by-step, step 8): a
module-level adapter, a `FeedSource` with its own `CircuitBreaker` in the server's
`_FEED_SOURCES` list so `fetch_all_iocs` picks it up, a single-feed tool, a
`list_available_feeds` entry, a `feed_status.json` entry and a source-matrix entry. The base class handles validation, dedup, and `FetchResult`.

## Why credentials, not adapters, are the deliverable here

The original [issue #1](https://github.com/kj299/threat-intel/issues/1)
acceptance criterion is *"securely store and retrieve credentials for REST APIs,
gRPC endpoints, MQTT brokers, WebSockets, GraphQL services."* That is exactly
what the credential bundles deliver and what the test suite covers. The transport
abstraction makes plugging in a real feed a two-method exercise — but the feed
itself only exists once you point it at a real endpoint you have access to.
