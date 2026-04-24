# SPDX-License-Identifier: Apache-2.0
"""Streaming wordlist loader."""

from __future__ import annotations

from collections.abc import Iterable, Iterator
from pathlib import Path

from .leetspeak import leetspeak_normalizes_to


class WordlistSet:
    """Case-insensitive in-memory set loaded from a plaintext wordlist."""

    def __init__(self, entries: Iterable[str]):
        self._entries = {normalized for entry in entries if (normalized := _normalize(entry))}
        entries_by_length: dict[int, list[str]] = {}
        for entry in self._entries:
            entries_by_length.setdefault(len(entry), []).append(entry)
        self._entries_by_length = {
            length: tuple(values) for length, values in entries_by_length.items()
        }

    @classmethod
    def from_path(cls, path: str | Path) -> WordlistSet:
        return cls(iter_wordlist_entries(path))

    def __contains__(self, value: object) -> bool:
        return isinstance(value, str) and value.casefold() in self._entries

    def __len__(self) -> int:
        return len(self._entries)

    def __iter__(self) -> Iterator[str]:
        return iter(self._entries)

    def contains_leetspeak_variant(self, value: str) -> bool:
        """Return whether any stored entry can be produced by normalizing value."""

        folded = value.casefold()
        return any(
            leetspeak_normalizes_to(folded, entry)
            for entry in self._entries_by_length.get(len(folded), ())
        )


def iter_wordlist_entries(path: str | Path) -> Iterator[str]:
    """Yield normalized entries from a plaintext wordlist without loading the file at once."""

    path = Path(path)
    with path.open("r", encoding="utf-8", errors="ignore") as handle:
        for raw_line in handle:
            if normalized := _normalize(raw_line):
                yield normalized


def load_wordlist(path: str | Path) -> WordlistSet:
    """Load a wordlist file into a case-insensitive set."""

    return WordlistSet.from_path(path)


def _normalize(entry: str) -> str:
    return entry.rstrip("\r\n").casefold()
