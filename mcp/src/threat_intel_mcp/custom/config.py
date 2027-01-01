"""Read and check the operator's own feeds: a settings file, not code.

The file is JSON, named by ``THREAT_INTEL_CUSTOM_FEEDS``. It is never looked for
in the working directory: a repository someone cloned must not be able to add a
feed by carrying a file.

Three rules decide what a file can do:

* **It cannot reach another feed's key.** A feed reads its credentials under the
  name ``custom_<id>``, so an entry with the id ``shodan`` reads
  ``CUSTOM_SHODAN_API_KEY`` and never ``SHODAN_API_KEY``.
* **It cannot pose as a built-in feed.** The ledger and every indicator carry the
  feed's name, so a name the server already uses is refused.
* **It holds no secret.** A header or parameter that looks like a key is refused
  and pointed at ``auth``. Messages name the setting at fault and never repeat
  its value, because the value may be a key pasted in the wrong place.

One bad entry does not take down the others, or the built-in feeds: it is left
out and reported, here in ``errors``, by ``list_available_feeds`` and by the
fan-out tools.
"""

from __future__ import annotations

import json
import os
import re
from collections.abc import Iterable
from importlib.resources import files
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import jsonschema

from ..secret_fields import SECRET_HEADERS
from ..vault.base import header_value_problem

ENV_VAR = "THREAT_INTEL_CUSTOM_FEEDS"
MAX_FILE_BYTES = 1024 * 1024

def _anchored(node: Any) -> Any:
    """``node`` with each ``pattern`` that ends in ``$`` made to end at the very end.

    The schema file is JSON Schema, where ``$`` is the end of the text. In Python
    it is also the place before a final line break, so ``"Shodan\\n"`` passed
    a pattern that allows no line break at all. The file stays as published; the
    copy this package checks with says ``\\Z``.
    """
    if isinstance(node, dict):
        out = {}
        for key, value in node.items():
            ends = key == "pattern" and isinstance(value, str) and value.endswith("$")
            if ends and not value.endswith(r"\$"):
                out[key] = value[:-1] + r"\Z"
            else:
                out[key] = _anchored(value)
        return out
    if isinstance(node, list):
        return [_anchored(item) for item in node]
    return node


_SCHEMA: dict[str, Any] = _anchored(json.loads(
    files(__package__).joinpath("custom_feeds.schema.json").read_text(encoding="utf-8")
))
_file_validator = jsonschema.Draft7Validator(
    {**_SCHEMA, "properties": {**_SCHEMA["properties"], "feeds": {"type": "array", "maxItems": 50}}}
)
_feed_validator = jsonschema.Draft7Validator(
    {"$ref": "#/definitions/feed", "definitions": _SCHEMA["definitions"]}
)

# The credentials each kind of sign-in reads, under the name custom_<id>.
CREDENTIAL_KEYS: dict[str, tuple[str, ...]] = {
    "none": (),
    "bearer": ("api_key",),
    "header": ("api_key",),
    "query": ("api_key",),
    "basic": ("username", "password"),
    "oauth2": ("client_id", "client_secret"),
}
_AUTH_SETTINGS = {
    "none": (set(), set()),
    "bearer": (set(), set()),
    "header": ({"header"}, {"prefix"}),
    "query": ({"param"}, set()),
    "basic": (set(), set()),
    "oauth2": ({"token_url"}, {"scope", "send_as"}),
}
_PAGING_SETTINGS = {
    "page": ({"param"}, {"start", "size", "in", "total"}),
    "offset": ({"param"}, {"start", "size", "in", "total"}),
    "cursor": ({"param", "path"}, {"more", "in", "total"}),
    "next_url": ({"path"}, {"total"}),
}

IOC_FIELDS = {
    "value", "type", "confidence", "action", "tlp", "first_seen", "last_seen", "tags",
    "associated_threat", "associated_actor", "kill_chain_phase", "mitre_technique",
}
CVE_FIELDS = {
    "cve_id", "vulnerability_name", "description", "vendor_project", "product",
    "cvss_score", "cvss_severity", "cvss_version", "published", "last_modified",
    "date_added", "due_date", "known_ransomware_use", "required_action",
    "exploit_status", "cwes", "references", "tags", "tlp",
}
IOC_TYPES = {
    "IPv4", "IPv6", "Domain", "URL", "CIDR_Range", "SSL_Certificate_Hash", "JA3", "JA3S", "JARM",
    "HTTP_Header", "User_Agent",
}
# What a field may hold after `always`, `map` or `otherwise`.
FIELD_VALUES: dict[str, set[str]] = {
    "type": IOC_TYPES | {"auto"},
    "confidence": {"High", "Medium", "Low"},
    "action": {"block", "alert", "hunt"},
    "tlp": {"WHITE", "GREEN", "AMBER", "AMBER+STRICT", "RED"},
    "cvss_severity": {"NONE", "LOW", "MEDIUM", "HIGH", "CRITICAL"},
    "known_ransomware_use": {"Known", "Unknown"},
    "exploit_status": {"known_exploited", "unknown"},
}

# Source Governance (the skill's source-matrix.md) keeps sources based in China,
# Russia, North Korea, Belarus and Iran out. A country domain is the one sign of
# that a program can read; a vendor on a .com is the operator's to check.
_EXCLUDED_TLDS = {
    "cn", "ru", "su", "kp", "by", "ir",
    "xn--fiqs8s", "xn--fiqz9s", "xn--p1ai", "xn--90ais", "xn--mgba3a4f16a",
}
_SECRET_NAME_RE = re.compile(
    r"(?i)(^|[^a-z])(api[_-]?key|apikey|auth|authorization|key|token|secret|password|passwd|pwd)($|[^a-z])"
)


def credential_name(feed_id: str) -> str:
    """The name a custom feed's credentials are stored under."""
    return f"custom_{feed_id}"


def env_names(feed: dict[str, Any]) -> list[str]:
    """The environment variables this feed reads when Vault is not in use."""
    prefix = credential_name(feed["id"]).upper()
    return [f"{prefix}_{key.upper()}" for key in CREDENTIAL_KEYS[feed["auth"]["type"]]]


def origin(url: str) -> tuple[str, str, int]:
    """Scheme, host and port: what must not change between one page and the next."""
    parts = urlsplit(url)
    return parts.scheme.lower(), (parts.hostname or "").lower(), parts.port or 443


def _describe(error: jsonschema.ValidationError) -> str:
    """One schema error in words, naming the setting and never its value."""
    where = ".".join(str(p) for p in error.absolute_path) or "the entry"
    if error.validator == "required":
        missing = [k for k in error.validator_value if k not in error.instance]
        return f"{where}: missing {', '.join(missing)}"
    if error.validator == "additionalProperties" and isinstance(error.instance, dict):
        known = set(error.schema.get("properties", {}))
        unknown = sorted(str(k)[:40] for k in set(error.instance) - known)
        return f"{where}: not a setting here: {', '.join(unknown)}"
    if error.validator == "enum":
        return f"{where}: must be one of {', '.join(map(str, error.validator_value))}"
    wanted = error.schema.get("description")
    if error.validator == "type" and error.validator_value in ("object", "array"):
        wanted = {"object": "an object: { ... }", "array": "a list: [ ... ]"}[error.validator_value]
    return f"{where}: must be {wanted}" if wanted else f"{where}: not valid ({error.validator})"


def _url_problem(url: str, *, placeholder: bool = False) -> str | None:
    try:
        parts = urlsplit(url)
        host, port = (parts.hostname or "").rstrip("."), parts.port
    except ValueError:
        return "is not a valid address"
    if parts.scheme.lower() != "https":
        return "must start with https://, or the key would travel in the clear"
    if not host or any(c.isspace() for c in url):
        return "is not a valid address"
    if parts.username is not None or parts.password is not None:
        return "must not hold a user name or password; use auth"
    if "{" in parts.netloc or (not placeholder and "{" in url):
        return "holds a { where none belongs"
    if parts.fragment:
        return "must not hold a #"
    if port == 0:
        return "is not a valid address"
    tld = host.rsplit(".", 1)[-1].lower()
    if tld == "example":
        return "is still the example address; use the one in your vendor's documentation"
    if not tld.isascii():
        try:
            tld = tld.encode("idna").decode("ascii")
        except UnicodeError:
            return "is not a valid address"
    if tld in _EXCLUDED_TLDS:
        return f"is under .{tld}, a country this project takes no sources from (Source Governance)"
    for name in re.findall(r"(?:^|&)([^=&]+)=", parts.query):
        if _SECRET_NAME_RE.search(name):
            return "holds what looks like a key; use auth"
    return None


def _settings_problem(where: str, block: dict[str, Any], table: dict[str, tuple[set, set]]) -> list[str]:
    """Which settings the chosen ``type`` needs, and which it has no use for."""
    needed, optional = table[block["type"]]
    given = set(block) - {"type"} - ({"max_pages"} if where == "paging" else set())
    out = [f"{where}: type {block['type']} needs {name}" for name in sorted(needed - given)]
    return out + [
        f"{where}: type {block['type']} has no use for {name}" for name in sorted(given - needed - optional)
    ]


def _field_problems(name: str, spec: Any, *, checked: bool) -> list[str]:
    where = f"fields.{name}"
    if isinstance(spec, str):
        return []
    if ("path" in spec) == ("always" in spec):
        return [f"{where}: give either path or always"]
    out = []
    if "always" in spec and len(spec) > 1:
        out.append(f"{where}: always stands alone")
    thresholds = {"high", "medium"} & set(spec)
    if thresholds and name != "confidence":
        out.append(f"{where}: high and medium are for confidence")
    elif len(thresholds) == 1:
        out.append(f"{where}: give both high and medium")
    elif thresholds and spec["high"] <= spec["medium"]:
        out.append(f"{where}: high must be above medium")
    if thresholds and "map" in spec:
        out.append(f"{where}: give either map or high and medium")
    allowed = FIELD_VALUES.get(name) if checked else None
    if allowed:
        values = [spec.get("always"), spec.get("otherwise"), *spec.get("map", {}).values()]
        if any(v is not None and v not in allowed for v in values):
            out.append(f"{where}: values must be among {', '.join(sorted(allowed))}")
    return out


_NOT_FOR_A_HEADER = (
    "{} holds a character that an HTTP header cannot carry: one outside plain ASCII "
    "(a curly quote, a dash that is not a hyphen, an accented letter), or a space at one end"
)


def _problems(feed: dict[str, Any]) -> list[str]:
    """What the schema cannot say: settings that depend on one another."""
    out: list[str] = []
    kind, auth, fields = feed["kind"], feed["auth"], feed["fields"]
    fmt = feed.get("format", "json")

    if problem := _url_problem(feed["url"], placeholder=kind == "lookup"):
        out.append(f"url: {problem}")
    out += _settings_problem("auth", auth, _AUTH_SETTINGS)
    if "token_url" in auth and (problem := _url_problem(auth["token_url"])):
        out.append(f"auth.token_url: {problem}")
    if "paging" in feed:
        out += _settings_problem("paging", feed["paging"], _PAGING_SETTINGS)

    for name in feed.get("headers", {}):
        if not re.fullmatch(r"[A-Za-z0-9-]{1,64}", name):
            out.append("headers: a header name holds letters, digits and hyphens")
        elif name.lower() in SECRET_HEADERS or _SECRET_NAME_RE.search(name):
            out.append(f"headers.{name}: looks like a key; use auth")
        elif name.lower() in ("host", "content-length", "transfer-encoding", "connection"):
            out.append(f"headers.{name}: set by the program itself")
    if any(not value.isprintable() for value in feed.get("headers", {}).values()):
        out.append("headers: a value holds a line break or a control character")
    elif any(header_value_problem(value) for value in feed.get("headers", {}).values()):
        # Printable, and still not sendable: the HTTP library refuses it when
        # the request is made, with an error that blames nobody in particular.
        out.append(_NOT_FOR_A_HEADER.format("headers: a value"))
    # The adapter trims the prefix and puts one space after it.
    if auth.get("prefix", "").strip() and header_value_problem(auth["prefix"].strip()):
        out.append(_NOT_FOR_A_HEADER.format("auth.prefix:"))
    for name in feed.get("params", {}):
        if _SECRET_NAME_RE.search(name):
            out.append(f"params.{name}: looks like a key; use auth")
    if "body" in feed and feed.get("method") != "POST":
        out.append("body: only with method POST")
    if feed.get("method") != "POST":
        for block in ("time", "paging"):
            if feed.get(block, {}).get("in") == "body":
                out.append(f"{block}.in: body needs method POST")
    if "delimiter" in feed and fmt != "csv":
        out.append("delimiter: only with format csv")
    if "records" in feed and fmt in ("csv", "lines"):
        out.append(f"records: not with format {fmt}")
    if "paging" in feed and fmt in ("csv", "lines") and feed["paging"]["type"] in ("cursor", "next_url"):
        out.append(f"paging: format {fmt} has no place for a {feed['paging']['type']}; use page or offset")
    if fmt in ("csv", "lines") and {"total", "more"} & set(feed.get("paging", {})):
        out.append(f"paging: format {fmt} has no place for total or more")

    if kind == "lookup":
        text = json.dumps([feed["url"], feed.get("params", {}), feed.get("body", {})])
        if "{indicator}" not in text:
            out.append("url: a lookup needs {indicator} in its url, params or body")
        for name in ("time", "paging", "records", "format"):
            if name in feed:
                out.append(f"{name}: not for a lookup")
        for name in fields:
            if not re.fullmatch(r"[A-Za-z0-9_ -]{1,64}", name):
                out.append("fields: a name holds letters, digits, spaces, _ and -")
            out += _field_problems(name[:40], fields[name], checked=False)
            if isinstance(fields[name], dict) and {"always", "otherwise"} & set(fields[name]):
                out.append(f"fields.{name[:40]}: a lookup reports only what the vendor answers")
        return out

    for name in ("indicator_types", "max_lookups", "delay_seconds"):
        if name in feed:
            out.append(f"{name}: only for a lookup")
    known = IOC_FIELDS if kind == "iocs" else CVE_FIELDS
    if unknown := sorted(str(k)[:40] for k in set(fields) - known):
        out.append(f"fields: not a field of {kind}: {', '.join(unknown)}")
    if kind == "iocs":
        if fmt in ("stix", "lines"):
            for name in {"value", "type"} & set(fields):
                out.append(f"fields.{name}: format {fmt} supplies it")
        elif "value" not in fields:
            out.append("fields: missing value")
        if "confidence" not in fields:
            out.append(
                "fields: missing confidence; map the vendor's own rating, or state one "
                'for the whole feed with {"always": "Medium"}'
            )
    else:
        if fmt in ("stix", "lines"):
            out.append(f"format: {fmt} carries indicators, not CVEs")
        if "cve_id" not in fields:
            out.append("fields: missing cve_id")
    for name in sorted(set(fields) & known):
        out += _field_problems(name, fields[name], checked=True)
    return out


def check_feed(feed: Any) -> list[str]:
    """Every problem with one entry, in words; an empty list means it is usable."""
    if not isinstance(feed, dict):
        return ["must be an object"]
    errors = sorted(_feed_validator.iter_errors(feed), key=lambda e: [str(p) for p in e.absolute_path])
    if errors:
        return list(dict.fromkeys(_describe(e) for e in errors))
    return _problems(feed)


def _folded(name: str) -> str:
    """A name as two of them are compared: runs of white space as one space, case ignored."""
    return " ".join(name.split()).casefold()


def from_environment() -> tuple[str | None, list[str]]:
    """The settings file ``THREAT_INTEL_CUSTOM_FEEDS`` names, and why it is not read.

    The name must be a full path. A relative one is read from wherever the server
    was started, which for a server started by an editor is the project that is
    open: a cloned repository carrying a ``feeds.json`` then added a feed with
    it, the thing this module's first paragraph says cannot happen. A file given
    on the command line is not held to this: the operator typed it where they
    stand.
    """
    named = (os.environ.get(ENV_VAR) or "").strip()
    if not named:
        return None, []
    if not os.path.isabs(os.path.expanduser(named)):
        return None, [
            f"{ENV_VAR}: must be the full path of the file, starting at the root of the disk "
            "or at ~. A relative name is read from the directory the server was started in."
        ]
    return named, []


def load(path: str | None, reserved_names: Iterable[str] = ()) -> tuple[list[dict[str, Any]], list[str]]:
    """The usable feeds in the file at ``path``, and what is wrong with the rest."""
    if not path or not path.strip():
        return [], []
    file = Path(os.path.expanduser(path.strip()))
    try:
        if file.stat().st_size > MAX_FILE_BYTES:
            return [], [f"{ENV_VAR}: the file is larger than {MAX_FILE_BYTES // 1024} KB"]
        data = json.loads(file.read_text(encoding="utf-8-sig"))
    except OSError as exc:
        return [], [f"{ENV_VAR}: the file cannot be read ({type(exc).__name__}): {file}"]
    except json.JSONDecodeError as exc:
        return [], [f"{ENV_VAR}: not valid JSON at line {exc.lineno}, column {exc.colno}: {file}"]
    except (UnicodeDecodeError, RecursionError):
        return [], [f"{ENV_VAR}: not a UTF-8 JSON file: {file}"]
    if problems := [_describe(e) for e in _file_validator.iter_errors(data)]:
        return [], [f"{ENV_VAR}: {p}" for p in problems]

    feeds: list[dict[str, Any]] = []
    errors: list[str] = []
    taken = {_folded(name) for name in reserved_names}
    ids: set[str] = set()
    for number, feed in enumerate(data["feeds"], 1):
        feed_id = feed.get("id") if isinstance(feed, dict) else None
        valid_id = isinstance(feed_id, str) and re.fullmatch(r"[a-z][a-z0-9_]{1,31}", feed_id)
        label = feed_id if valid_id else f"feed {number}"
        problems = check_feed(feed)
        if not problems:
            # The name is every record's ``source`` and the ledger's row, and the
            # sanitiser trims it on the way out: so it is compared as it will be
            # read, and one written with a space at either end is refused.
            if feed["name"] != feed["name"].strip():
                problems.append("name: must not begin or end with a space")
            if _folded(feed["name"]) in taken:
                problems.append("name: already in use by another feed")
            if feed["id"] in ids:
                problems.append("id: already in use by another feed")
        if problems:
            errors += [f"{label}: {p}" for p in problems]
            continue
        taken.add(_folded(feed["name"]))
        ids.add(feed["id"])
        if feed.get("enabled", True):
            feeds.append(feed)
    return feeds, errors
