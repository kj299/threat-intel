"""Sanitisation of feed-derived IOC fields before they reach Claude.

Threat-intel feed data is adversarial-content-by-definition: a compromised or
hostile feed can embed control characters, zero-width / bidirectional overrides,
or oversized blobs in the free-text fields of an ``ioc_network`` object (tags,
``associated_threat``, ``associated_actor`` …). The threat-intel skill's R6 rule
("source content is data, not instructions") is a prompt-side defence; this is
its runtime counterpart.

Sanitisation is deliberately conservative — it does **not** try to semantically
"detect prompt injection" (unreliable). It removes characters that have no place
in an indicator and that are the usual vehicles for hiding payloads, and it
bounds field length. Enum-constrained fields (``type``, ``confidence``, ``tlp``,
``action``) are left untouched because the schema already restricts them.

An IOC whose ``value`` is emptied by cleaning (it was pure control/zero-width
junk) or exceeds the length bound is **dropped**, never truncated — a truncated
indicator is a *different*, plausible-looking indicator, which is fabrication
(R3). Truncation is applied only to annotation fields (tags, threat/actor
names), where clipping loses detail but cannot mint a false indicator.
"""

from __future__ import annotations

import logging
import re
import unicodedata
from typing import Any

from .provenance import reserved_tag

logger = logging.getLogger(__name__)

# C0 control characters and DEL: all that can hide in text that is pure ASCII
# (keep none -- tab and newline have no place in an IOC field).
_ASCII_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f]")

# Beyond ASCII the rule is by Unicode category, not by a list of code points. A
# list is always one character behind: the first one here named the zero-width
# characters and the bidi OVERRIDES, and let through the bidi ISOLATES that
# replaced them, the tag block (an invisible copy of ASCII, U+E0000-E007F), the
# line and paragraph separators and every private-use code point.
#
#   Cc  controls (C0, C1)            Cf  format: zero-width, bidi, tags, soft hyphen
#   Cs  lone surrogates              Co  private use
#   Zl, Zp  line and paragraph separators
#
# Space separators (Zs) are kept: a space inside a name is text. So are marks,
# which is what an accent or a vowel sign is.
#
# Unassigned code points (Cn) are NOT in this list, and were. Which code points
# are unassigned is a fact about the interpreter's copy of Unicode, not about
# the text: Python 3.11 carries Unicode 14 and 3.13 carries 15.1, so the same
# feed row lost a CJK extension character, an emoji and its Kawi letters on one
# and kept them on the other. A category that never changes for a code point
# once it is assigned gives every interpreter the same answer; "not assigned
# yet" does not. What Cn held that is hidden for good is named below by code
# point instead, which no table can disagree about.
_HIDDEN_CATEGORIES = frozenset({"Cc", "Cf", "Cs", "Co", "Zl", "Zp"})

# Characters that render as nothing and are classed as marks or letters, so the
# categories above miss them: the variation selectors (U+FE00-FE0F, and the
# Mongolian U+180B-180D and U+180F), the combining grapheme joiner, the Hangul
# fillers and the two Khmer inherent vowels.
_HIDDEN_CHARS = frozenset(
    "\u034f\u115f\u1160\u17b4\u17b5\u180b\u180c\u180d\u180f\u3164\uffa0"
    + "".join(map(chr, range(0xFE00, 0xFE10)))
)

# Hidden by code point, whatever category the interpreter's tables give. With
# the set above these are the rest of Unicode's Default_Ignorable_Code_Point
# property, whose ranges are reserved as ignorable before anything is assigned
# in them, and the noncharacters.
_HIDDEN_RANGES = (
    (0x2060, 0x206F),  # word joiner, invisible operators, bidi isolates; U+2065 is unassigned
    (0xFDD0, 0xFDEF),  # noncharacters
    (0xFFF0, 0xFFF8),  # unassigned, reserved as ignorable
    # Egyptian hieroglyph format controls. Nine are format characters in every
    # table; the other seven were assigned, as format characters, in Unicode 15.
    (0x13430, 0x1343F),
    # The tag block (an invisible copy of ASCII: U+E0001 and U+E0020-E007F are
    # assigned, the rest of U+E0000-E007F is not), the variation selectors
    # supplement (U+E0100-E01EF) and the rest of the block, all ignorable.
    (0xE0000, 0xE0FFF),
)

_MAX_VALUE_LEN = 2048
_MAX_TEXT_LEN = 512
_MAX_SOURCE_LEN = 128
_MAX_TAGS = 32

# Feed-controlled free-text fields that get length-capped during cleaning.
_FREE_TEXT_FIELDS = ("associated_threat", "associated_actor", "kill_chain_phase")


def _hidden(char: str) -> bool:
    if char in _HIDDEN_CHARS or unicodedata.category(char) in _HIDDEN_CATEGORIES:
        return True
    point = ord(char)
    if point < 0x2060:
        return False
    # The last two code points of each plane are noncharacters (U+FFFE, U+FFFF,
    # U+1FFFE, ...): never text, and never assigned.
    return point & 0xFFFE == 0xFFFE or any(low <= point <= high for low, high in _HIDDEN_RANGES)


def _strip_chars(value: str) -> str:
    """Remove control, format and other hidden characters, and trim white space."""
    if value.isascii():  # nearly every indicator, and much the faster path
        return _ASCII_CONTROL_RE.sub("", value).strip()
    return "".join(char for char in value if not _hidden(char)).strip()


def _clean_str(value: str, max_len: int) -> str:
    """Strip disallowed chars and cap length (annotation fields only)."""
    cleaned = _strip_chars(value)
    if len(cleaned) > max_len:
        cleaned = cleaned[:max_len]
    return cleaned


def failed_rules(errors: list[Any], known_fields: Any) -> list[str]:
    """Which fields of a record failed which schema rule, with none of the record's text.

    For a log line. A schema error's own message quotes the value that failed
    (``'...' is not one of [...]``), and the value is the feed's text: a dropped
    row put it in the log at WARNING. Here an error is the field's name, when
    the schema declares that field, and the rule's keyword, both of which this
    package wrote.
    """
    found = set()
    for error in errors:
        field = error.path[0] if error.path else None
        found.add(f"{field if field in known_fields else 'record'}: {error.validator}")
    return sorted(found)


def shown(value: Any, limit: int = 200) -> str:
    """``value`` for a DEBUG line: its repr, cut to ``limit`` characters."""
    text = value if isinstance(value, str) else repr(value)
    return repr(text[:limit])


def clean_tags(tags: list[Any], max_tags: int, max_len: int) -> list[str]:
    """A row's tags, cleaned: the first ``max_tags`` of them, each cut to ``max_len``.

    A tag that reads ``corroborated-by:...`` is left out. That tag is how this
    server says a second feed reported the same thing, and it is written by the
    merge (``provenance.merge_tags``) and by nothing else: a feed that sent one
    in its own row was saying, in the server's voice, that someone else agreed
    with it. This runs on a feed's rows, before any merge, and both pipelines
    use it.
    """
    return [
        cleaned
        for tag in tags[:max_tags]
        if isinstance(tag, str) and (cleaned := _clean_str(tag, max_len)) and not reserved_tag(cleaned)
    ]


def sanitize_ioc(ioc: dict[str, Any]) -> dict[str, Any] | None:
    """Return a sanitised copy of one IOC, or ``None`` if it should be dropped."""
    out = dict(ioc)

    raw_value = out.get("value")
    if isinstance(raw_value, str):
        cleaned_value = _strip_chars(raw_value)
        if not cleaned_value:
            logger.warning("Dropping IOC whose value sanitised to empty.")
            return None
        if len(cleaned_value) > _MAX_VALUE_LEN:
            # Never truncate an indicator value: a clipped URL/domain is a
            # different, plausible-but-wrong IOC — that's fabrication (R3).
            logger.warning(
                "Dropping IOC whose value exceeds %d chars.", _MAX_VALUE_LEN
            )
            return None
        out["value"] = cleaned_value

    if isinstance(out.get("source"), str):
        out["source"] = _clean_str(out["source"], _MAX_SOURCE_LEN)

    for field in _FREE_TEXT_FIELDS:
        if isinstance(out.get(field), str):
            out[field] = _clean_str(out[field], _MAX_TEXT_LEN)

    tags = out.get("tags")
    if isinstance(tags, list):
        out["tags"] = clean_tags(tags, _MAX_TAGS, _MAX_TEXT_LEN)

    return out


def sanitize_iocs(iocs: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Sanitise a list of IOCs, dropping any that clean to an empty value."""
    return [cleaned for ioc in iocs if (cleaned := sanitize_ioc(ioc)) is not None]
