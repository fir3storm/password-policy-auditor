# SPDX-License-Identifier: Apache-2.0
"""Report rendering helpers."""

from __future__ import annotations

import json
from collections import Counter
from dataclasses import asdict

from .auditor import AuditResult


def summarize_results(results: list[AuditResult]) -> dict[str, object]:
    """Build aggregate counters for an audit run."""

    reason_counts: Counter[str] = Counter()
    passed = 0
    failed = 0

    for result in results:
        if result.status == "PASS":
            passed += 1
        else:
            failed += 1
        reason_counts.update(result.failures)

    return {
        "total": len(results),
        "pass": passed,
        "fail": failed,
        "per_reason_counts": dict(sorted(reason_counts.items())),
    }


def render_text_report(results: list[AuditResult]) -> str:
    """Render a human-readable report without plaintext passwords."""

    lines = []
    for result in results:
        if result.status == "PASS":
            lines.append(f"{result.index}:{result.fingerprint} PASS")
        else:
            lines.append(f"{result.index}:{result.fingerprint} FAIL: {', '.join(result.failures)}")

    summary = summarize_results(results)
    lines.append(f"Summary: total={summary['total']} pass={summary['pass']} fail={summary['fail']}")
    return "\n".join(lines)


def render_json_report(results: list[AuditResult]) -> str:
    """Render a JSON report that mirrors the CLI output contract."""

    payload = {
        "results": [asdict(result) for result in results],
        "summary": summarize_results(results),
    }
    return json.dumps(payload, indent=2, sort_keys=False)
