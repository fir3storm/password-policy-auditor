import pytest

from password_policy_auditor.auditor import AuditError, audit_passwords, parse_password_lines
from password_policy_auditor.policy import Policy
from password_policy_auditor.wordlist import WordlistSet


def test_audit_passwords_aggregates_failures_with_inline_wordlist():
    policy = Policy(
        min_length=8,
        deny_common_substrings=("password",),
        wordlist_check=True,
        leetspeak_normalize=True,
    ).with_wordlist(WordlistSet(["helloxyz!"]))

    records = parse_password_lines(
        [
            "alice:Strong!234",
            "bob:Xbob!2345",
            "he11oXYZ!",
        ]
    )

    results = audit_passwords(records, policy)

    assert [result.status for result in results] == ["PASS", "FAIL", "FAIL"]
    assert results[0].failures == ()
    assert "username_not_substring" in results[1].failures
    assert "not_in_wordlist" in results[2].failures
    assert all(len(result.fingerprint) == 8 for result in results)


def test_audit_passwords_requires_wordlist_when_policy_enables_it():
    with pytest.raises(AuditError, match="wordlist"):
        audit_passwords(parse_password_lines(["Example!234"]), Policy(wordlist_check=True))
