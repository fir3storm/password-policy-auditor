# SPDX-License-Identifier: Apache-2.0
"""Password auditing pipeline."""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path

from .checks import (
    PasswordSubject,
    char_classes_present,
    length_max,
    length_min,
    min_distinct_classes,
    no_denied_substring,
    no_repeated_char_run,
    no_sequential_run,
    not_in_wordlist,
    username_not_substring,
)
from .policy import Policy

_CHECKS = (
    length_min,
    length_max,
    char_classes_present,
    min_distinct_classes,
    no_repeated_char_run,
    no_sequential_run,
    no_denied_substring,
    not_in_wordlist,
    username_not_substring,
)


class AuditError(ValueError):
    """Raised when auditing cannot proceed."""


@dataclass(frozen=True, slots=True)
class PasswordRecord:
    """A single password record with optional username context."""

    index: int
    secret: str
    username: str | None = None

    @property
    def fingerprint(self) -> str:
        return sha256(self.secret.encode("utf-8")).hexdigest()[:8]

    def as_subject(self) -> PasswordSubject:
        return PasswordSubject(secret=self.secret, username=self.username)


@dataclass(frozen=True, slots=True)
class AuditResult:
    """Auditing outcome for a single password."""

    index: int
    fingerprint: str
    status: str
    failures: tuple[str, ...]


def parse_password_lines(lines: Iterable[str]) -> list[PasswordRecord]:
    """Parse password file lines into indexed records."""

    records: list[PasswordRecord] = []
    for raw_line in lines:
        line = raw_line.rstrip("\r\n")
        if line == "":
            continue
        username, secret = _split_password_line(line)
        records.append(PasswordRecord(index=len(records) + 1, secret=secret, username=username))
    return records


def load_passwords(path: str | Path) -> list[PasswordRecord]:
    """Load password records from a file."""

    path = Path(path)
    with path.open("r", encoding="utf-8", errors="ignore") as handle:
        return parse_password_lines(handle)


def audit_passwords(records: Iterable[PasswordRecord], policy: Policy) -> list[AuditResult]:
    """Apply all configured checks to each password record."""

    if policy.wordlist_check and policy.wordlist is None:
        raise AuditError("policy enables wordlist_check but no wordlist was provided")

    results: list[AuditResult] = []
    for record in records:
        failures: list[str] = []
        subject = record.as_subject()
        for check in _CHECKS:
            failures.extend(check(subject, policy))
        status = "PASS" if not failures else "FAIL"
        results.append(
            AuditResult(
                index=record.index,
                fingerprint=record.fingerprint,
                status=status,
                failures=tuple(failures),
            )
        )
    return results


def _split_password_line(line: str) -> tuple[str | None, str]:
    if ":" not in line:
        return None, line
    username, secret = line.split(":", 1)
    return (username or None), secret
