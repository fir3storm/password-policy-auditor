# SPDX-License-Identifier: Apache-2.0
"""Command-line interface."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import __version__
from .auditor import AuditError, audit_passwords, load_passwords
from .downloader import (
    DEFAULT_ROCKYOU_SHA256,
    DEFAULT_ROCKYOU_URL,
    DownloadError,
    download_with_sha256,
)
from .policy import PolicyError, load_policy
from .report import render_json_report, render_text_report
from .wordlist import load_wordlist


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="password-policy-auditor")
    parser.add_argument("--passwords", type=Path, help="plaintext password file to audit")
    parser.add_argument("--policy", type=Path, help="JSON policy file")
    parser.add_argument("--wordlist", type=Path, help="optional plaintext wordlist file")
    parser.add_argument("--format", choices=("text", "json"), default="text")
    parser.add_argument(
        "--download-rockyou",
        nargs=2,
        metavar=("URL", "DEST"),
        help="download a rockyou archive or wordlist and verify it with --sha256",
    )
    parser.add_argument("--sha256", help="expected SHA-256 digest for --download-rockyou")
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__} - powered by Abhirup Guha",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        return int(exc.code)

    if args.download_rockyou:
        return _run_download_mode(args)

    if args.passwords is None or args.policy is None:
        parser.print_usage(sys.stderr)
        print(
            "error: --passwords and --policy are required unless --download-rockyou is used",
            file=sys.stderr,
        )
        return 2

    try:
        policy = load_policy(args.policy)
        if args.wordlist is not None:
            policy = policy.with_wordlist(load_wordlist(args.wordlist))
        results = audit_passwords(load_passwords(args.passwords), policy)
    except (AuditError, DownloadError, OSError, PolicyError, ValueError) as exc:
        print(f"Fatal: {exc}", file=sys.stderr)
        return 2

    report = render_json_report(results) if args.format == "json" else render_text_report(results)
    print(report)
    return 0 if all(result.status == "PASS" for result in results) else 1


def _run_download_mode(args: argparse.Namespace) -> int:
    url, destination = args.download_rockyou
    if not args.sha256:
        print(
            "--sha256 is required for --download-rockyou.\n"
            f"Suggested URL: {DEFAULT_ROCKYOU_URL}\n"
            f"Suggested SHA-256: {DEFAULT_ROCKYOU_SHA256}",
            file=sys.stderr,
        )
        return 2

    try:
        downloaded = download_with_sha256(url, destination, args.sha256)
    except (DownloadError, OSError, ValueError) as exc:
        print(f"Fatal: {exc}", file=sys.stderr)
        return 2

    print(f"Downloaded {downloaded}")
    return 0
