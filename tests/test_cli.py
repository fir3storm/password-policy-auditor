import json

from password_policy_auditor.cli import main


def test_cli_text_mode_hides_plaintext_passwords(local_tmp_path, capsys):
    passwords_path = local_tmp_path / "passwords.txt"
    policy_path = local_tmp_path / "policy.json"
    wordlist_path = local_tmp_path / "wordlist.txt"

    passwords_path.write_text("alice:Strong!234\nhe11o\n", encoding="utf-8")
    policy_path.write_text(
        json.dumps(
            {
                "min_length": 5,
                "max_length": 128,
                "require_classes": ["lower"],
                "min_classes": 1,
                "deny_user_info": True,
                "deny_common_substrings": [],
                "deny_repeats_over": 3,
                "deny_sequential_over": 4,
                "wordlist_check": True,
                "leetspeak_normalize": True,
            }
        ),
        encoding="utf-8",
    )
    wordlist_path.write_text("hello\n", encoding="utf-8")

    exit_code = main(
        [
            "--passwords",
            str(passwords_path),
            "--policy",
            str(policy_path),
            "--wordlist",
            str(wordlist_path),
        ]
    )
    captured = capsys.readouterr()

    assert exit_code == 1
    assert "PASS" in captured.out
    assert "FAIL" in captured.out
    assert "Strong!234" not in captured.out + captured.err
    assert "he11o" not in captured.out + captured.err


def test_cli_json_mode_hides_plaintext_passwords(local_tmp_path, capsys):
    passwords_path = local_tmp_path / "passwords.txt"
    policy_path = local_tmp_path / "policy.json"
    wordlist_path = local_tmp_path / "wordlist.txt"

    passwords_path.write_text("bob:Xbob!2345\n", encoding="utf-8")
    policy_path.write_text(
        json.dumps(
            {
                "min_length": 8,
                "max_length": 128,
                "require_classes": ["lower"],
                "min_classes": 1,
                "deny_user_info": True,
                "deny_common_substrings": [],
                "deny_repeats_over": 3,
                "deny_sequential_over": 4,
                "wordlist_check": False,
                "leetspeak_normalize": True,
            }
        ),
        encoding="utf-8",
    )
    wordlist_path.write_text("", encoding="utf-8")

    exit_code = main(
        [
            "--passwords",
            str(passwords_path),
            "--policy",
            str(policy_path),
            "--format",
            "json",
            "--wordlist",
            str(wordlist_path),
        ]
    )
    captured = capsys.readouterr()
    payload = json.loads(captured.out)

    assert exit_code == 1
    assert payload["results"][0]["status"] == "FAIL"
    assert "Xbob!2345" not in captured.out + captured.err


def test_cli_version_banner_is_readable_ascii(capsys):
    exit_code = main(["--version"])
    captured = capsys.readouterr()

    assert exit_code == 0
    assert "password-policy-auditor" in captured.out
    assert " - powered by Abhirup Guha" in captured.out
    assert "\u2014" not in captured.out
