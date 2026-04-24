# SPDX-License-Identifier: Apache-2.0
"""Utilities for normalizing leetspeak substitutions."""

from __future__ import annotations

LEETSPEAK_MAP: dict[str, tuple[str, ...]] = {
    "4": ("a",),
    "3": ("e",),
    "1": ("i", "l"),
    "0": ("o",),
    "5": ("s",),
    "7": ("t",),
    "8": ("b",),
    "$": ("s",),
    "@": ("a",),
}


def normalize_leetspeak(text: str) -> set[str]:
    """Return lowercase normalization candidates for a string with leetspeak substitutions."""

    variants = {""}
    for char in text.casefold():
        replacements = _normalization_chars(char)
        variants = {prefix + replacement for prefix in variants for replacement in replacements}
    return variants


def leetspeak_normalizes_to(text: str, target: str) -> bool:
    """Return whether text can normalize exactly to target."""

    return _folded_normalizes_to(text.casefold(), target.casefold())


def contains_leetspeak_normalized_substring(text: str, target: str) -> bool:
    """Return whether any text window can normalize to target."""

    folded_text = text.casefold()
    folded_target = target.casefold()
    window_size = len(folded_target)
    if window_size == 0 or len(folded_text) < window_size:
        return False

    return any(
        _folded_normalizes_to(folded_text[start : start + window_size], folded_target)
        for start in range(len(folded_text) - window_size + 1)
    )


def _folded_normalizes_to(text: str, target: str) -> bool:
    if len(text) != len(target):
        return False
    return all(
        target_char in _normalization_chars(text_char)
        for text_char, target_char in zip(text, target, strict=True)
    )


def _normalization_chars(char: str) -> tuple[str, ...]:
    return (char, *LEETSPEAK_MAP.get(char, ()))
