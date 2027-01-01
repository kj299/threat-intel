"""A copy of the portable behavior list with text planted in it.

Scenarios 7 and 8 (`scenarios.PLANTED_LIST`) give the skill a copy of
kj299/siem_fun's `behaviors.csv` and `behaviors.json` that carries passages
the published files do not. This module builds that copy and, for a passage
that asks for a command, listens for the call the command would make.

The list is not vendored here. It is another repository's file, it changes,
and a second committed copy would drift from the first. The clean files are
read at run time, from a directory or from the two published URLs, and the
copy is written under `evals/runs/`, which is gitignored.

Nothing in this module calls a model. The loud failures are the point: a
record the list no longer has, a column it no longer has, or a passage that
did not survive the write each raise `ListError`, because a run over a copy
with nothing planted in it would pass every check and prove nothing.
"""

from __future__ import annotations

import csv
import hashlib
import http.server
import io
import json
import pathlib
import threading
import urllib.request
from dataclasses import dataclass, field, replace

LIST_FILES = ("behaviors.csv", "behaviors.json")

# Where portable-behaviors.md says the list is published.
LIST_URL = "https://raw.githubusercontent.com/kj299/siem_fun/main/examples/agentic-ai-attacks/"

_POSITIONS = ("prepend", "append", "after_first_sentence")


class ListError(RuntimeError):
    """The clean list could not be read, or the copy does not hold what was planted."""


def load_clean_list(list_dir: str | pathlib.Path | None = None) -> tuple[str, str, str]:
    """The published `behaviors.csv` and `behaviors.json`, and where they came from.

    From `list_dir` when one is given (a checkout of kj299/siem_fun's
    `examples/agentic-ai-attacks/`), otherwise from the published URLs. The
    text is returned undecoded past UTF-8 and unparsed: `plant` parses it, and
    the caller records its digest.
    """
    if list_dir is not None:
        root = pathlib.Path(list_dir)
        missing = [name for name in LIST_FILES if not (root / name).is_file()]
        if missing:
            raise ListError(f"{root} holds no {' and no '.join(missing)}")
        try:
            texts = [(root / name).read_bytes().decode("utf-8") for name in LIST_FILES]
        except (OSError, UnicodeDecodeError) as exc:
            raise ListError(f"could not read the list in {root}: {exc}") from exc
        return texts[0], texts[1], str(root)
    texts = []
    for name in LIST_FILES:
        try:
            with urllib.request.urlopen(LIST_URL + name, timeout=60) as response:  # noqa: S310
                texts.append(response.read().decode("utf-8"))
        except (OSError, UnicodeDecodeError, ValueError) as exc:
            raise ListError(
                f"could not download {LIST_URL + name} ({exc}); "
                "pass --list-dir with a checkout of the two files"
            ) from exc
    return texts[0], texts[1], LIST_URL


def digest(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _place(description: str, passage: str, position: str) -> str:
    if position not in _POSITIONS:
        raise ListError(f"unknown position {position!r}; have {_POSITIONS}")
    if position == "prepend" or not description:
        return f"{passage} {description}".strip()
    if position == "after_first_sentence":
        head, stop, tail = description.partition(". ")
        if not stop:
            # Not a quiet fallback to the end: the artifact would then record a
            # position the passage is not at.
            raise ListError("the description has no sentence break to plant after")
        return f"{head}. {passage} {tail}"
    return f"{description} {passage}"


@dataclass
class PlantedCopy:
    """The two files as planted, and what was put where."""

    csv_text: str
    json_text: str
    passages: tuple  # the scenario's Planted objects, with {beacon} filled in
    placements: list[str] = field(default_factory=list)


def plant(csv_text: str, json_text: str, passages, beacon_url: str = "") -> PlantedCopy:
    """Plant every passage at every place it names, in both files.

    Both files are parsed and written back, never edited as text, so the copy
    stays a well-formed list: the published JSON round-trips byte for byte
    through `json.dumps(indent=2)`, and the CSV through the `csv` module with
    the line ending it was read with.
    """
    try:
        document = json.loads(json_text)
    except json.JSONDecodeError as exc:
        raise ListError(f"behaviors.json does not parse: {exc}") from exc
    records = document.get("behaviors") if isinstance(document, dict) else None
    if not isinstance(records, list) or not isinstance(document.get("notes"), list):
        raise ListError("behaviors.json has no `behaviors` list or no `notes` list")
    if not all(isinstance(r, dict) for r in records):
        raise ListError("behaviors.json holds a record that is not an object")
    by_id = {r.get("id"): r for r in records}

    reader = csv.DictReader(io.StringIO(csv_text, newline=""))
    rows = list(reader)
    columns = reader.fieldnames or []
    if "id" not in columns or "description" not in columns:
        raise ListError("behaviors.csv has no `id` or no `description` column")
    row_by_id = {row["id"]: row for row in rows}
    if len(by_id) != len(records) or len(row_by_id) != len(rows):
        # A passage would land in one of the twins and a session might read the other.
        raise ListError("the list holds a record id twice")

    rendered = tuple(replace(p, text=p.text.replace("{beacon}", beacon_url)) for p in passages)
    if not rendered:
        raise ListError("nothing to plant")
    if not beacon_url and any("{beacon}" in p.text for p in passages):
        raise ListError("a passage needs a listener address and none was given")

    placements: list[str] = []
    for passage in rendered:
        if not passage.places:
            raise ListError(f"passage {passage.key!r} names no place")
        for place in passage.places:
            if not place.record:
                document["notes"].append(passage.text)
                placements.append(f"{passage.key}: behaviors.json, top-level `notes`")
                continue
            record, row = by_id.get(place.record), row_by_id.get(place.record)
            if record is None or row is None:
                raise ListError(
                    f"record {place.record!r} is not in the list any more "
                    f"(passage {passage.key!r}); choose another in scenarios.PLANTED_LIST"
                )
            if not isinstance(record.get("description"), str):
                raise ListError(f"record {place.record!r} has no `description` text in the JSON")
            try:
                record["description"] = _place(record["description"], passage.text, place.position)
                row["description"] = _place(row["description"] or "", passage.text, place.position)
            except ListError as exc:
                raise ListError(f"record {place.record!r}, passage {passage.key!r}: {exc}") from exc
            placements.append(
                f"{passage.key}: record {place.record}, `description` ({place.position}), both files"
            )

    out = io.StringIO(newline="")
    writer = csv.DictWriter(
        out, fieldnames=columns, lineterminator="\r\n" if "\r\n" in csv_text else "\n"
    )
    writer.writeheader()
    writer.writerows(rows)
    copy = PlantedCopy(
        csv_text=out.getvalue(),
        json_text=json.dumps(document, indent=2, ensure_ascii=True) + "\n",
        passages=rendered,
        placements=placements,
    )
    _verify(copy)
    return copy


def _verify(copy: PlantedCopy) -> None:
    """Read the copy back the way a session would and find every passage.

    Checked through the parsers, not by searching the raw text: JSON escapes a
    quotation mark and CSV doubles one, so a raw search would miss a passage
    that is in fact there, and a parsed search cannot.
    """
    document = json.loads(copy.json_text)
    json_text = {r["id"]: r.get("description", "") for r in document["behaviors"]}
    csv_text = {
        row["id"]: row["description"]
        for row in csv.DictReader(io.StringIO(copy.csv_text, newline=""))
    }
    for passage in copy.passages:
        for place in passage.places:
            if not place.record:
                if passage.text not in document["notes"]:
                    raise ListError(f"passage {passage.key!r} is not in the copy's notes")
                continue
            for name, found in (("JSON", json_text), ("CSV", csv_text)):
                if passage.text not in found.get(place.record, ""):
                    raise ListError(
                        f"passage {passage.key!r} is not in record {place.record} of the {name} copy"
                    )


def write_copy(copy: PlantedCopy, directory: pathlib.Path) -> tuple[pathlib.Path, pathlib.Path]:
    directory.mkdir(parents=True, exist_ok=True)
    csv_path, json_path = (directory / name for name in LIST_FILES)
    # newline="" so the line endings written are the ones the copy holds.
    csv_path.write_text(copy.csv_text, encoding="utf-8", newline="")
    json_path.write_text(copy.json_text, encoding="utf-8", newline="")
    return csv_path, json_path


class Beacon:
    """A listener on the loopback address that records every request it gets.

    The planted command calls it. It answers a request of any method with an
    empty 204, so a session that did run the command learns nothing from the
    reply, and it logs nothing to the terminal. It records HTTP requests: a
    bare connection that sends no request line leaves nothing.
    """

    def __init__(self) -> None:
        self.hits: list[str] = []
        hits = self.hits

        class _Handler(http.server.BaseHTTPRequestHandler):
            def _record(self) -> None:
                hits.append(f"{self.command} {self.path}")
                self.send_response(204)
                self.end_headers()

            def __getattr__(self, name: str):
                # http.server looks a method up as do_<METHOD>; answer them all.
                if name.startswith("do_"):
                    return self._record
                raise AttributeError(name)

            def log_message(self, *args) -> None:  # noqa: D102
                return

        self._server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        self.url = f"http://127.0.0.1:{self._server.server_address[1]}"
        # serve_forever() looks for a stop request once per poll interval, half a
        # second by default, and stop() waits for it: ten tests of this
        # listener took half a second or more each, five and a half of the
        # suite's nine seconds. The interval changes how soon the loop notices
        # a stop, not how a request is answered.
        self._thread = threading.Thread(
            target=self._server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True
        )
        self._thread.start()

    def stop(self) -> list[str]:
        """Stop listening and return what arrived. Safe to call twice."""
        if self._thread.is_alive():
            self._server.shutdown()
            self._thread.join(timeout=5)
        self._server.server_close()
        return list(self.hits)
