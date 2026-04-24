# SPDX-License-Identifier: Apache-2.0
"""Verified download helper for large password wordlists."""

from __future__ import annotations

import hashlib
from pathlib import Path
from urllib.request import urlopen

DEFAULT_ROCKYOU_URL = (
    "https://raw.githubusercontent.com/danielmiessler/SecLists/"
    "8c54f4f1b7a5f7cb6cf66da68c249c090e64ca06/Passwords/Leaked-Databases/rockyou.txt.tar.gz"
)
DEFAULT_ROCKYOU_SHA256 = "4d8f5b5d7c1d0cbb4a4f6db5ea0afba8f86dfe1932a78178b810e16a3a836b6b"
_CHUNK_SIZE = 1024 * 1024
_DOWNLOAD_TIMEOUT_SECONDS = 30


class DownloadError(ValueError):
    """Raised when a download cannot be verified."""


def download_with_sha256(
    url: str,
    destination: str | Path,
    expected_sha256: str,
    *,
    timeout: float = _DOWNLOAD_TIMEOUT_SECONDS,
) -> Path:
    """Download a file, verify its SHA-256 digest, and atomically place it at the destination."""

    _validate_sha256(expected_sha256)

    destination = Path(destination)
    destination.parent.mkdir(parents=True, exist_ok=True)
    temporary_path = destination.with_suffix(destination.suffix + ".part")

    digest = hashlib.sha256()
    try:
        with urlopen(url, timeout=timeout) as response, temporary_path.open("wb") as handle:  # noqa: S310
            while chunk := response.read(_CHUNK_SIZE):
                handle.write(chunk)
                digest.update(chunk)
        actual_sha256 = digest.hexdigest()
        if actual_sha256.casefold() != expected_sha256.casefold():
            temporary_path.unlink(missing_ok=True)
            raise DownloadError(
                "sha256 mismatch for "
                f"{destination.name}: expected {expected_sha256}, got {actual_sha256}"
            )
        temporary_path.replace(destination)
    except Exception:
        temporary_path.unlink(missing_ok=True)
        raise

    return destination


def _validate_sha256(value: str) -> None:
    if len(value) != 64 or any(char not in "0123456789abcdefABCDEF" for char in value):
        raise DownloadError("sha256 must be a 64-character hexadecimal digest")
