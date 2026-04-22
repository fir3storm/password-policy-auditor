from password_policy_auditor.leetspeak import normalize_leetspeak


def test_normalize_leetspeak_rewrites_documented_substitutions():
    variants = normalize_leetspeak("P@55w0rd")

    assert "password" in variants
    assert "p@55w0rd" in variants


def test_normalize_leetspeak_handles_ambiguous_one_mapping():
    variants = normalize_leetspeak("he11o")

    assert "hello" in variants
    assert "heiio" in variants
    assert "he11o" in variants
