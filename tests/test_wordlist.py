from password_policy_auditor.wordlist import WordlistSet, iter_wordlist_entries, load_wordlist


def test_iter_wordlist_entries_streams_and_normalizes(local_tmp_path):
    wordlist_path = local_tmp_path / "words.txt"
    wordlist_path.write_text("Password\nhello\n\nPASSWORD\n", encoding="utf-8")

    assert list(iter_wordlist_entries(wordlist_path)) == ["password", "hello", "password"]


def test_load_wordlist_builds_case_insensitive_set(local_tmp_path):
    wordlist_path = local_tmp_path / "words.txt"
    wordlist_path.write_text("Alpha\nbeta\nALPHA\n", encoding="utf-8")

    wordlist = load_wordlist(wordlist_path)

    assert len(wordlist) == 2
    assert "alpha" in wordlist
    assert "BETA" in wordlist
    assert "gamma" not in wordlist


def test_wordlistset_accepts_inline_iterables():
    wordlist = WordlistSet(["One", "two", "ONE"])

    assert len(wordlist) == 2
    assert "one" in wordlist
    assert "THREE" not in wordlist


def test_wordlistset_checks_leetspeak_variants_by_length():
    wordlist = WordlistSet(["password"])

    assert wordlist.contains_leetspeak_variant("P@55w0rd")
    assert not wordlist.contains_leetspeak_variant("1" * 80)
