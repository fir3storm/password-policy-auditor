# SPDX-License-Identifier: Apache-2.0
"""Password policy model and JSON loader."""

from __future__ import annotations

import json
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any

ALLOWED_CLASSES = ("lower", "upper", "digit", "symbol")
_JSON_FIELDS = {
    "min_length",
    "max_length",
    "require_classes",
    "min_classes",
    "deny_user_info",
    "deny_common_substrings",
    "deny_repeats_over",
    "deny_sequential_over",
    "wordlist_check",
    "leetspeak_normalize",
}


class PolicyError(ValueError):
    """Raised when policy loading or validation fails."""


@dataclass(frozen=True, slots=True)
class Policy:
    """Validated runtime password policy."""

    min_length: int = 12
    max_length: int = 128
    require_classes: tuple[str, ...] = ("lower", "upper", "digit", "symbol")
    min_classes: int = 3
    deny_user_info: bool = True
    deny_common_substrings: tuple[str, ...] = ("password", "qwerty", "letmein")
    deny_repeats_over: int = 3
    deny_sequential_over: int = 4
    wordlist_check: bool = True
    leetspeak_normalize: bool = True
    wordlist: Any | None = field(default=None, compare=False, repr=False)

    def validate(self) -> None:
        """Validate field types and value ranges."""

        self._require_int("min_length", self.min_length, minimum=1)
        self._require_int("max_length", self.max_length, minimum=self.min_length)
        self._require_int("min_classes", self.min_classes, minimum=0, maximum=len(ALLOWED_CLASSES))
        self._require_int("deny_repeats_over", self.deny_repeats_over, minimum=1)
        self._require_int("deny_sequential_over", self.deny_sequential_over, minimum=1)

        if not isinstance(self.deny_user_info, bool):
            raise PolicyError("deny_user_info must be a boolean")
        if not isinstance(self.wordlist_check, bool):
            raise PolicyError("wordlist_check must be a boolean")
        if not isinstance(self.leetspeak_normalize, bool):
            raise PolicyError("leetspeak_normalize must be a boolean")

        if any(not isinstance(value, str) for value in self.require_classes):
            raise PolicyError("require_classes must contain strings")
        if len(set(self.require_classes)) != len(self.require_classes):
            raise PolicyError("require_classes must not contain duplicates")
        invalid_classes = [value for value in self.require_classes if value not in ALLOWED_CLASSES]
        if invalid_classes:
            allowed = ", ".join(ALLOWED_CLASSES)
            invalid = ", ".join(invalid_classes)
            raise PolicyError(f"invalid require_classes values: {invalid}; allowed: {allowed}")

        if any(not isinstance(value, str) or not value for value in self.deny_common_substrings):
            raise PolicyError("deny_common_substrings must contain non-empty strings")

    def with_wordlist(self, wordlist: Any) -> Policy:
        """Attach a runtime wordlist instance to the validated policy."""

        return replace(self, wordlist=wordlist)

    @staticmethod
    def _require_int(name: str, value: Any, *, minimum: int, maximum: int | None = None) -> None:
        if isinstance(value, bool) or not isinstance(value, int):
            raise PolicyError(f"{name} must be an integer")
        if value < minimum:
            raise PolicyError(f"{name} must be >= {minimum}")
        if maximum is not None and value > maximum:
            raise PolicyError(f"{name} must be <= {maximum}")


def policy_from_dict(data: dict[str, Any]) -> Policy:
    """Build and validate a policy from a decoded JSON object."""

    if not isinstance(data, dict):
        raise PolicyError("policy JSON must decode to an object")

    unknown_fields = sorted(set(data) - _JSON_FIELDS)
    if unknown_fields:
        raise PolicyError(f"unknown policy keys: {', '.join(unknown_fields)}")

    defaults = Policy()
    require_classes = data.get("require_classes")
    deny_common_substrings = data.get("deny_common_substrings")

    if require_classes is None:
        require_classes = list(defaults.require_classes)
    if deny_common_substrings is None:
        deny_common_substrings = list(defaults.deny_common_substrings)

    if not isinstance(require_classes, list):
        raise PolicyError("require_classes must be a JSON array")
    if not isinstance(deny_common_substrings, list):
        raise PolicyError("deny_common_substrings must be a JSON array")

    policy = Policy(
        min_length=data.get("min_length", defaults.min_length),
        max_length=data.get("max_length", defaults.max_length),
        require_classes=tuple(require_classes),
        min_classes=data.get("min_classes", defaults.min_classes),
        deny_user_info=data.get("deny_user_info", defaults.deny_user_info),
        deny_common_substrings=tuple(deny_common_substrings),
        deny_repeats_over=data.get("deny_repeats_over", defaults.deny_repeats_over),
        deny_sequential_over=data.get("deny_sequential_over", defaults.deny_sequential_over),
        wordlist_check=data.get("wordlist_check", defaults.wordlist_check),
        leetspeak_normalize=data.get("leetspeak_normalize", defaults.leetspeak_normalize),
    )
    policy.validate()
    return policy


def load_policy(path: str | Path) -> Policy:
    """Load a policy from a JSON file."""

    path = Path(path)
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise PolicyError(f"unable to read policy file: {path}") from exc
    except json.JSONDecodeError as exc:
        raise PolicyError(f"invalid policy JSON: {exc.msg}") from exc
    return policy_from_dict(data)
