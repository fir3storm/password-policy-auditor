from password_policy_auditor.checks import (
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
from password_policy_auditor.policy import Policy
from password_policy_auditor.wordlist import WordlistSet


def test_length_min_pass_and_fail_cases():
    policy = Policy(min_length=4)

    assert length_min("Ab1!", policy) == []
    assert length_min("abc", policy) == ["length_min"]
    assert length_min("", policy) == ["length_min"]


def test_length_max_pass_and_fail_cases():
    policy = Policy(min_length=1, max_length=4)

    assert length_max("Ab1!", policy) == []
    assert length_max("Ab1!x", policy) == ["length_max"]
    assert length_max("toolong", policy) == ["length_max"]


def test_char_classes_present_pass_and_fail_cases():
    policy = Policy(require_classes=("lower", "upper", "digit", "symbol"))

    assert char_classes_present("Ab1!", policy) == []
    assert char_classes_present("abc123", policy) == [
        "char_classes_present:upper",
        "char_classes_present:symbol",
    ]
    assert char_classes_present("ABC!!!", policy) == [
        "char_classes_present:lower",
        "char_classes_present:digit",
    ]


def test_min_distinct_classes_pass_and_fail_cases():
    policy = Policy(min_classes=3)

    assert min_distinct_classes("Ab1", policy) == []
    assert min_distinct_classes("abcdef", policy) == ["min_distinct_classes"]
    assert min_distinct_classes("ABC123", policy) == ["min_distinct_classes"]


def test_no_repeated_char_run_pass_and_fail_cases():
    policy = Policy(deny_repeats_over=3)

    assert no_repeated_char_run("aaabB1!", policy) == []
    assert no_repeated_char_run("aaaaB1!", policy) == ["no_repeated_char_run"]
    assert no_repeated_char_run("x!!!!z", policy) == ["no_repeated_char_run"]


def test_no_sequential_run_pass_and_fail_cases():
    policy = Policy(deny_sequential_over=4)

    assert no_sequential_run("acdfhJ9!", policy) == []
    assert no_sequential_run("abcdeJ9!", policy) == ["no_sequential_run"]
    assert no_sequential_run("QwertY!9", policy) == ["no_sequential_run"]


def test_no_denied_substring_pass_and_fail_cases():
    policy = Policy(
        deny_common_substrings=("password", "letmein"),
        leetspeak_normalize=True,
    )

    assert no_denied_substring("StrongHorse!7", policy) == []
    assert no_denied_substring("MyPASSWORD!7", policy) == ["no_denied_substring"]
    assert no_denied_substring("1etme1n!7", policy) == ["no_denied_substring"]


def test_no_denied_substring_avoids_expanding_all_leetspeak_variants():
    policy = Policy(
        deny_common_substrings=("password",),
        leetspeak_normalize=True,
    )

    assert no_denied_substring("1" * 80, policy) == []


def test_not_in_wordlist_pass_and_fail_cases():
    policy = Policy(wordlist_check=True).with_wordlist(WordlistSet(["hello", "welcome123"]))

    assert not_in_wordlist("UniqueSecret!9", policy) == []
    assert not_in_wordlist("hello", policy) == ["not_in_wordlist"]
    assert not_in_wordlist("we1come123", policy) == ["not_in_wordlist"]


def test_not_in_wordlist_avoids_expanding_all_leetspeak_variants():
    policy = Policy(wordlist_check=True, leetspeak_normalize=True).with_wordlist(
        WordlistSet(["password"])
    )

    assert not_in_wordlist("1" * 80, policy) == []


def test_username_not_substring_pass_and_fail_cases():
    policy = Policy(deny_user_info=True)

    assert username_not_substring(PasswordSubject("Unique!234", "alice"), policy) == []
    assert username_not_substring(PasswordSubject("ALICE!234", "alice"), policy) == [
        "username_not_substring"
    ]
    assert username_not_substring(PasswordSubject("xxbobyy!9", "bob"), policy) == [
        "username_not_substring"
    ]
