"""Load JSON / NDJSON exports, auto-detect the source of each record."""

from __future__ import annotations

import json
import logging
import os
import stat
from collections import Counter
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from pydantic import ValidationError

from hunterscope.ingest.eml import parse_eml
from hunterscope.ingest.parsers import PARSERS, detect_source, parse_windows
from hunterscope.models import Event

_log = logging.getLogger(__name__)

_MAX_DIAGNOSTICS = 1000  # a file full of garbage must not exhaust memory; `skipped` still counts everything
_MAX_LOGGED_PER_FILE = 3


@dataclass(frozen=True)
class Diagnostic:
    """Why a file or record was skipped. Never carries any of its content."""

    path: str
    reason: str
    record: int | None = None  # line number (NDJSON) or 1-based array index; None = the whole file


@dataclass
class LoadResult:
    events: list[Event] = field(default_factory=list)
    skipped: int = 0
    sources: Counter[str] = field(default_factory=Counter)
    diagnostics: list[Diagnostic] = field(default_factory=list)


@dataclass
class _FileProblems:
    count: int = 0
    samples: list[str] = field(default_factory=list)


def _describe(exc: Exception) -> str:
    """Exception messages can quote record values, so only types and field names are reported."""
    if isinstance(exc, ValidationError):
        fields = sorted({str(err["loc"][0]) for err in exc.errors() if err["loc"]})
        return f"invalid value in field(s): {', '.join(fields)}"
    return f"parse error ({type(exc).__name__})"


# (position, record, problem): exactly one of `record` / `problem` is set.
_Item = tuple[int | None, dict[str, Any] | None, str | None]


def _item(position: int, rec: Any) -> _Item:
    if isinstance(rec, dict):
        return position, rec, None
    return position, None, "record is not a JSON object"


def _iter_records(text: str) -> Iterator[_Item]:
    """Yield the records of a JSON document (object, array, Graph envelope) or of NDJSON lines."""
    try:
        doc = json.loads(text)
    except (ValueError, RecursionError):
        # Not split with splitlines(): U+2028 and friends are legal inside JSON strings.
        for number, line in enumerate(text.split("\n"), start=1):
            if not line.strip():
                continue
            try:
                rec = json.loads(line)
            except (ValueError, RecursionError):
                yield number, None, "invalid JSON"
                continue
            yield _item(number, rec)
        return
    if isinstance(doc, dict):
        # Graph API style envelope: {"value": [...]}
        doc = doc["value"] if isinstance(doc.get("value"), list) else [doc]
    if not isinstance(doc, list):
        yield None, None, "unsupported JSON structure (expected an object or an array)"
        return
    for index, rec in enumerate(doc, start=1):
        yield _item(index, rec)


_SUFFIXES = {".json", ".ndjson", ".jsonl", ".eml"}


def _walk(root: Path, on_error: Callable[[str, OSError], None]) -> list[Path]:
    """Supported files under `root`; unreadable directories are reported instead of silently dropped."""
    found: list[Path] = []
    for folder, _, names in os.walk(root, onerror=lambda exc: on_error(str(exc.filename), exc)):
        for name in names:
            path = Path(folder, name)
            # exists-but-not-regular (FIFO, socket, device) would block or never end; broken links are kept
            if path.suffix.lower() in _SUFFIXES and (path.is_file() or not os.path.exists(path)):
                found.append(path)
    return sorted(found)


def _file_key(path: Path) -> tuple[object, ...]:
    """Identity of the file itself, so relative/absolute spellings, symlinks and hard links collapse."""
    try:
        st = os.stat(path)
    except (OSError, ValueError):
        st = None
    if st is not None and st.st_ino:
        return st.st_dev, st.st_ino
    return (os.path.normcase(os.path.realpath(path)),)


def expand_paths(
    paths: Iterable[Path], on_error: Callable[[str, OSError], None] = lambda path, exc: None
) -> list[Path]:
    """Directories are expanded (recursively) to the supported log/mail files they contain.

    Each file is listed once, however many of the inputs lead to it.
    """
    out: dict[tuple[object, ...], Path] = {}
    for path in map(Path, paths):
        for file in _walk(path, on_error) if os.path.isdir(path) else [path]:
            out.setdefault(_file_key(file), file)
    return list(out.values())


def load_events(paths: Iterable[Path], keep_raw: bool = False) -> LoadResult:
    """`keep_raw` retains each Windows record on its Event (needed by Sigma; costs memory on big exports).

    A bad file or record never aborts the import: it is counted in `skipped` and explained in `diagnostics`.
    """
    result = LoadResult()
    problems: dict[str, _FileProblems] = {}

    def skip(path: str, reason: str, record: int | None = None) -> None:
        result.skipped += 1
        if len(result.diagnostics) < _MAX_DIAGNOSTICS:
            result.diagnostics.append(Diagnostic(path, reason, record))
        found = problems.get(path)
        if found is None:
            found = problems[path] = _FileProblems()
        found.count += 1
        if len(found.samples) < _MAX_LOGGED_PER_FILE:
            where = "file" if record is None else f"record/line {record}"
            found.samples.append(f"{where}: {reason}")

    def unreadable(path: str, exc: OSError | ValueError) -> None:
        skip(path, f"cannot read ({type(exc).__name__})")

    for path in expand_paths(paths, on_error=unreadable):
        name = str(path)
        try:
            mode = path.stat().st_mode
        except (OSError, ValueError) as exc:
            unreadable(name, exc)
            continue
        if not stat.S_ISREG(mode):
            skip(name, "not a regular file")
            continue
        if path.suffix.lower() == ".eml":
            try:
                emails = parse_eml(path)
            except OSError as exc:
                unreadable(name, exc)
                continue
            except Exception as exc:  # the stdlib email parser raises many types on hostile input
                skip(name, f"invalid e-mail ({type(exc).__name__})")
                continue
            result.events.extend(emails)
            result.sources["email"] += len(emails)
            continue
        try:
            text = path.read_text(encoding="utf-8-sig")
        except UnicodeError:
            skip(name, "invalid encoding (expected UTF-8)")
            continue
        except OSError as exc:
            unreadable(name, exc)
            continue
        for position, rec, problem in _iter_records(text):
            if rec is None:
                skip(name, problem or "invalid record", position)
                continue
            source = detect_source(rec)
            if source is None:
                skip(name, "unrecognized record type", position)
                continue
            try:
                if keep_raw and source == "windows":
                    event = parse_windows(rec, keep_raw=True)
                else:
                    event = PARSERS[source](rec)
            except Exception as exc:  # one hostile record must not cost the analyst the rest
                skip(name, f"{source}: {_describe(exc)}", position)
                continue
            result.events.append(event)
            result.sources[source] += 1

    for name, found in problems.items():
        shown = "; ".join(found.samples)
        remaining = found.count - len(found.samples)
        more = f"; +{remaining} more" if remaining else ""
        _log.warning("ingest: skipped %d item(s) in %r: %s%s", found.count, name, shown, more)
    result.events.sort(key=lambda e: e.ts)
    return result
