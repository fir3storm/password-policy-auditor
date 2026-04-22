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
        replacements = (char, *LEETSPEAK_MAP.get(char, ()))
        variants = {prefix + replacement for prefix in variants for replacement in replacements}
    return variants
