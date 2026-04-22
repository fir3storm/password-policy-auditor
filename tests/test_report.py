import json

from password_policy_auditor.auditor import AuditResult
from password_policy_auditor.report import render_json_report, render_text_report, summarize_results


def test_render_text_report_contains_status_lines_and_summary():
    results = [
        AuditResult(index=1, fingerprint="aaaaaaaa", status="PASS", failures=()),
        AuditResult(
            index=2,
            fingerprint="bbbbbbbb",
            status="FAIL",
            failures=("length_min", "not_in_wordlist"),
        ),
    ]

    report = render_text_report(results)

    assert "1:aaaaaaaa PASS" in report
    assert "2:bbbbbbbb FAIL: length_min, not_in_wordlist" in report
    assert "Summary: total=2 pass=1 fail=1" in report


def test_render_json_report_matches_required_shape():
    results = [
        AuditResult(index=1, fingerprint="aaaaaaaa", status="PASS", failures=()),
        AuditResult(index=2, fingerprint="bbbbbbbb", status="FAIL", failures=("length_min",)),
    ]

    payload = json.loads(render_json_report(results))

    assert payload["results"][0]["status"] == "PASS"
    assert payload["results"][1]["failures"] == ["length_min"]
    assert payload["summary"] == summarize_results(results)
