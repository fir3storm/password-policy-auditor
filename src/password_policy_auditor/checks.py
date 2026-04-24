# SPDX-License-Identifier: Apache-2.0
"""Pure policy check helpers."""

from __future__ import annotations

from dataclasses import dataclass
from string import ascii_lowercase, digits

from .leetspeak import contains_leetspeak_normalized_substring, normalize_leetspeak
from .policy import Policy

_SEQUENCES = (
    ascii_lowercase,
    digits,
    "qwertyuiop",
    "asdfghjkl",
    "zxcvbnm",
)
_SEQUENCE_INDEX = _SEQUENCES + tuple(sequence[::-1] for sequence in _SEQUENCES)


@dataclass(frozen=True, slots=True)
class PasswordSubject:
    """Password plus optional username context for pure checks."""

    secret: str
    username: str | None = None


def length_min(password: str | PasswordSubject, policy: Policy) -> list[str]:
    return ["length_min"] if len(_secret(password)) < policy.min_length else []


def length_max(password: str | PasswordSubject, policy: Policy) -> list[str]:
    return ["length_max"] if len(_secret(password)) > policy.max_length else []


def char_classes_present(password: str | PasswordSubject, policy: Policy) -> list[str]:
    secret = _secret(password)
    present = _class_names(secret)
    missing = [required for required in policy.require_classes if required not in present]
    return [f"char_classes_present:{name}" for name in missing]


def min_distinct_classes(password: str | PasswordSubject, policy: Policy) -> list[str]:
    return (
        ["min_distinct_classes"]
        if len(_class_names(_secret(password))) < policy.min_classes
        else []
    )


def no_repeated_char_run(password: str | PasswordSubject, policy: Policy) -> list[str]:
    secret = _secret(password)
    if not secret:
        return []

    current_run = 1
    longest_run = 1
    for left, right in zip(secret, secret[1:], strict=False):
        if left == right:
            current_run += 1
            longest_run = max(longest_run, current_run)
        else:
            current_run = 1
    return ["no_repeated_char_run"] if longest_run > policy.deny_repeats_over else []


def no_sequential_run(password: str | PasswordSubject, policy: Policy) -> list[str]:
    secret = _secret(password).casefold()
    window_size = policy.deny_sequential_over + 1
    if len(secret) < window_size:
        return []

    for start in range(len(secret) - window_size + 1):
        window = secret[start : start + window_size]
        if any(window in sequence for sequence in _SEQUENCE_INDEX):
            return ["no_sequential_run"]
    return []


def no_denied_substring(password: str | PasswordSubject, policy: Policy) -> list[str]:
    secret = _secret(password)
    needles = [value.casefold() for value in policy.deny_common_substrings]
    if policy.leetspeak_normalize:
        found = any(contains_leetspeak_normalized_substring(secret, needle) for needle in needles)
    else:
        folded_secret = secret.casefold()
        found = any(needle in folded_secret for needle in needles)

    if found:
        return ["no_denied_substring"]
    return []


def not_in_wordlist(password: str | PasswordSubject, policy: Policy) -> list[str]:
    if not policy.wordlist_check:
        return []
    if policy.wordlist is None:
        raise ValueError("wordlist_check is enabled but no wordlist is attached to the policy")

    secret = _secret(password)
    if secret.casefold() in policy.wordlist:
        return ["not_in_wordlist"]

    if policy.leetspeak_normalize:
        contains_variant = getattr(policy.wordlist, "contains_leetspeak_variant", None)
        if callable(contains_variant):
            return ["not_in_wordlist"] if contains_variant(secret) else []

        candidates = normalize_leetspeak(secret)
        if any(candidate in policy.wordlist for candidate in candidates):
            return ["not_in_wordlist"]

    return []


def username_not_substring(password: str | PasswordSubject, policy: Policy) -> list[str]:
    subject = _subject(password)
    if not policy.deny_user_info or not subject.username:
        return []
    return (
        ["username_not_substring"]
        if subject.username.casefold() in subject.secret.casefold()
        else []
    )


def _subject(password: str | PasswordSubject) -> PasswordSubject:
    if isinstance(password, PasswordSubject):
        return password
    return PasswordSubject(secret=password)


def _secret(password: str | PasswordSubject) -> str:
    return _subject(password).secret


def _class_names(secret: str) -> set[str]:
    classes: set[str] = set()
    if any(char.islower() for char in secret):
        classes.add("lower")
    if any(char.isupper() for char in secret):
        classes.add("upper")
    if any(char.isdigit() for char in secret):
        classes.add("digit")
    if any(not char.isalnum() for char in secret):
        classes.add("symbol")
    return classes
