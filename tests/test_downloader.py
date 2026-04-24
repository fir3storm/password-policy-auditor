import hashlib

from password_policy_auditor.cli import main
from password_policy_auditor.downloader import DEFAULT_ROCKYOU_SHA256, download_with_sha256


class FakeResponse:
    def __init__(self, payload: bytes):
        self._payload = payload
        self._offset = 0

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        return False

    def read(self, size: int) -> bytes:
        if self._offset >= len(self._payload):
            return b""
        chunk = self._payload[self._offset : self._offset + size]
        self._offset += len(chunk)
        return chunk


def test_download_with_sha256_writes_verified_file(local_tmp_path, monkeypatch):
    payload = b"verified download bytes"
    destination = local_tmp_path / "wordlist.txt"
    monkeypatch.setattr(
        "password_policy_auditor.downloader.urlopen",
        lambda url, timeout: FakeResponse(payload),
    )

    result = download_with_sha256(
        "https://example.invalid/wordlist.txt",
        destination,
        hashlib.sha256(payload).hexdigest(),
    )

    assert result == destination
    assert destination.read_bytes() == payload


def test_cli_download_hash_mismatch_returns_exit_2(local_tmp_path, monkeypatch, capsys):
    payload = b"not the expected bytes"
    destination = local_tmp_path / "rockyou.txt"
    monkeypatch.setattr(
        "password_policy_auditor.downloader.urlopen",
        lambda url, timeout: FakeResponse(payload),
    )

    exit_code = main(
        [
            "--download-rockyou",
            "https://example.invalid/rockyou.txt",
            str(destination),
            "--sha256",
            hashlib.sha256(b"different bytes").hexdigest(),
        ]
    )
    captured = capsys.readouterr()

    assert exit_code == 2
    assert "sha256 mismatch" in captured.err
    assert not destination.exists()


def test_cli_download_requires_sha256_and_prints_documented_default(capsys):
    exit_code = main(
        [
            "--download-rockyou",
            "https://example.invalid/rockyou.txt",
            "rockyou.txt",
        ]
    )
    captured = capsys.readouterr()

    assert exit_code == 2
    assert DEFAULT_ROCKYOU_SHA256 in captured.err


def test_download_with_sha256_passes_timeout_to_urlopen(local_tmp_path, monkeypatch):
    payload = b"verified download bytes"
    destination = local_tmp_path / "wordlist.txt"
    observed: dict[str, float] = {}

    def fake_urlopen(url, timeout):
        observed["timeout"] = timeout
        return FakeResponse(payload)

    monkeypatch.setattr("password_policy_auditor.downloader.urlopen", fake_urlopen)

    download_with_sha256(
        "https://example.invalid/wordlist.txt",
        destination,
        hashlib.sha256(payload).hexdigest(),
        timeout=7.5,
    )

    assert observed["timeout"] == 7.5
