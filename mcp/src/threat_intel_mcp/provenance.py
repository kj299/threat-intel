"""Preserve source evidence and distribution restrictions across merges."""
from copy import deepcopy

_TLP_RANK = {"WHITE": 0, "GREEN": 1, "AMBER": 2, "AMBER+STRICT": 3, "RED": 4}
_FIELDS = ("source", "confidence", "tlp", "first_seen", "last_seen", "retrieved_at",
           "cvss_score", "exploit_status", "references")

# How much evidence one merged record carries. A feed can repeat one indicator
# any number of times, each row a little different, and every row used to add
# an entry: the list grew with the feed, and each merge copied and compared all
# of it, so two thousand such rows took 49 seconds. No report reads a
# thirty-third sighting. One source gets at most ``MAX_EVIDENCE_PER_SOURCE`` of
# the places, so a feed that repeats itself cannot push another feed's evidence
# for the same indicator out of the record. And every source gets at least one,
# for as many sources as there are places: four feeds with eight rows each are
# the whole list, and a fifth feed's only sighting used to be the one left out.
# It now takes the place of one of the fullest source's rows. What did not fit
# is counted in ``source_evidence_omitted``, never dropped without a word.
MAX_EVIDENCE = 32
MAX_EVIDENCE_PER_SOURCE = 8


def omitted(record: dict, key: str = "source_evidence_omitted") -> int:
    """How many entries a record says were left out of one of its lists, so far."""
    count = record.get(key)
    return count if type(count) is int and count > 0 else 0


def _source_of(entry: dict) -> str | None:
    source = entry.get("source")
    return source if isinstance(source, str) else None


def merge_evidence(kept: dict, other: dict) -> dict:
    """Merge annotations without treating confidence as permission to share.

    Missing TLP is unknown, not an affirmative grant. Existing restrictions
    survive, and original evidence stays attached to each contributing source,
    up to the limits above.

    Returns a new record and changes neither input. An entry already in a
    record's ``source_evidence`` was copied when an earlier merge put it there
    and is carried over as it is; one made from a record's own fields is copied
    here, because that record may be a row of an adapter's cache.
    """
    result = dict(kept)
    evidence: list[dict] = []
    per_source: dict[object, int] = {}
    left_out = omitted(kept) + omitted(other)
    for record in (kept, other):
        listed = record.get("source_evidence")
        if isinstance(listed, list) and listed:
            entries, copy = listed, False
        else:
            entries, copy = [{key: record[key] for key in _FIELDS if key in record}], True
        for entry in entries:
            if not isinstance(entry, dict) or entry in evidence:
                continue
            source = _source_of(entry)
            if per_source.get(source, 0) >= MAX_EVIDENCE_PER_SOURCE:
                left_out += 1
                continue
            if len(evidence) >= MAX_EVIDENCE:
                left_out += 1
                # Full. A source with nothing here yet still gets its one
                # place, from the source that holds the most, and that row is
                # the one counted as left out. With every source down to one
                # row there is nothing to give.
                fullest = max(per_source, key=per_source.__getitem__)
                if source in per_source or per_source[fullest] < 2:
                    continue
                last = max(i for i, held in enumerate(evidence) if _source_of(held) == fullest)
                del evidence[last]
                per_source[fullest] -= 1
            per_source[source] = per_source.get(source, 0) + 1
            evidence.append(deepcopy(entry) if copy else entry)
    result["source_evidence"] = evidence
    if left_out:
        result["source_evidence_omitted"] = left_out
    labels = [r["tlp"] for r in (kept, other) if r.get("tlp") in _TLP_RANK]
    if labels:
        result["tlp"] = max(labels, key=_TLP_RANK.__getitem__)
    return result


# How many tags one merged record carries: ``MAX_TAGS`` of the feeds' own, and
# beside them one ``corroborated-by:`` tag for each other feed that reported it,
# up to ``MAX_TAGS_WITH_CORROBORATION`` in all. A row repeated a thousand times
# with other tags each time used to keep them all.
#
# Two rules, each from a review of the first version of this limit:
#
# * **A ``corroborated-by:`` tag is this server's statement, not a feed's.** The
#   sanitisers drop one that arrives in a feed's row (``reserved_tag``), so the
#   only ones a record holds were written here. They were exempt from the first
#   limit whoever wrote them, so one feed kept 128 tags by writing its own, and
#   a row from one feed could say another had corroborated it.
# * **Each source keeps a share.** The first list to arrive used to fill the
#   limit: a CVE row may hold 64 tags, which is all of it, so of two feeds with
#   full lists one kept 64 and the other none, while an indicator row may hold
#   32 and the same two feeds kept 32 each. A source that is new to the record
#   is now owed its part of the limit (one of two is half, one of three a
#   third), taken evenly from what each side holds, on both paths. A source
#   that is already there fills free room only, as before: a feed that repeats
#   itself cannot crowd out another's tags.
MAX_TAGS = 64
MAX_TAGS_WITH_CORROBORATION = 128

_CORROBORATED_BY = "corroborated-by:"


def reserved_tag(tag: object) -> bool:
    """Whether ``tag`` reads as this server's own ``corroborated-by:`` statement.

    For the sanitisers, which see a feed's text: however it is capitalised.
    """
    return isinstance(tag, str) and tag.casefold().startswith(_CORROBORATED_BY)


def _corroboration(tag: object) -> bool:
    return isinstance(tag, str) and tag.startswith(_CORROBORATED_BY)


def _sources(record: dict) -> set[str]:
    """The sources a record stands for: its own, and each one that corroborated it."""
    found = {tag[len(_CORROBORATED_BY):] for tag in record.get("tags") or [] if _corroboration(tag)}
    if isinstance(record.get("source"), str):
        found.add(record["source"])
    return found


def _spread(items: list, count: int) -> list:
    """``count`` of ``items``, taken evenly from start to end and kept in order.

    Evenly, not from the front: a list that already holds two sources' tags
    gives up its share from both, whichever came first.
    """
    if count >= len(items):
        return items
    return [items[index * len(items) // count] for index in range(max(count, 0))]


def merge_tags(kept: dict, other: dict) -> list:
    """The tags of a merged record: both lists, then who else reported it."""
    tags = list(kept.get("tags") or [])
    mine = [tag for tag in tags if not _corroboration(tag)]
    theirs: list = []
    for tag in other.get("tags") or []:
        if not _corroboration(tag) and tag not in mine and tag not in theirs:
            theirs.append(tag)

    if len(mine) + len(theirs) > MAX_TAGS:
        known = _sources(kept)
        new_sources = _sources(other) - known
        # A record that names no source still stands for one.
        owed = MAX_TAGS * len(new_sources) // (len(new_sources) + max(len(known), 1))
        room = max(MAX_TAGS - len(mine), 0)
        theirs = _spread(theirs, min(len(theirs), max(owed, room)))
        # Cut by place in the list, so that a tag written twice counts twice.
        places = set(_spread(list(range(len(mine))), MAX_TAGS - len(theirs)))
        kept_tags, place = [], 0
        for tag in tags:
            if _corroboration(tag):
                kept_tags.append(tag)
            else:
                if place in places:
                    kept_tags.append(tag)
                place += 1
        tags = kept_tags

    # Who else reported it: what each side already says, then the other side
    # itself. Never the record's own source, which is not someone else.
    kept_source, other_source = kept.get("source"), other.get("source")
    own = f"{_CORROBORATED_BY}{kept_source}" if kept_source else None
    named = [tag for tag in other.get("tags") or [] if _corroboration(tag)]
    if other_source and other_source != kept_source:
        named.append(f"{_CORROBORATED_BY}{other_source}")
    tags = (tags + theirs)[:MAX_TAGS_WITH_CORROBORATION]
    for tag in named:
        if tag != own and tag not in tags and len(tags) < MAX_TAGS_WITH_CORROBORATION:
            tags.append(tag)
    return tags
