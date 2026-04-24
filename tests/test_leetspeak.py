from password_policy_auditor.leetspeak import (
    contains_leetspeak_normalized_substring,
    leetspeak_normalizes_to,
    normalize_leetspeak,
)


def test_normalize_leetspeak_rewrites_documented_substitutions():
    variants = normalize_leetspeak("P@55w0rd")

    assert "password" in variants
    assert "p@55w0rd" in variants


def test_normalize_leetspeak_handles_ambiguous_one_mapping():
    variants = normalize_leetspeak("he11o")

    assert "hello" in variants
    assert "heiio" in variants
    assert "he11o" in variants


def test_leetspeak_normalizes_to_exact_target():
    assert leetspeak_normalizes_to("P@55w0rd", "password")
    assert not leetspeak_normalizes_to("P@55w0rd!", "password")
    assert not leetspeak_normalizes_to("P@55w0rd", "passwird")


def test_contains_leetspeak_normalized_substring():
    assert contains_leetspeak_normalized_substring("xxP@55w0rdyy", "password")
    assert not contains_leetspeak_normalized_substring("x" * 80, "password")
