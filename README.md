# password-policy-auditor

Audit password files against a JSON-defined password policy without ever printing plaintext passwords.

## Features

- Reads one password per line or `username:password` pairs.
- Enforces length, character-class, repeated-run, sequential-run, denied-substring, wordlist,
  and username-substring checks.
- Emits text or JSON reports keyed by line index plus an 8-character SHA-256 fingerprint.
- Includes an explicit `--download-rockyou` helper that refuses to run without a SHA-256 digest.

## Install

```bash
python -m venv .venv
. .venv/bin/activate
pip install -e ".[dev]"
```

On Windows PowerShell:

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
pip install -e ".[dev]"
```

## Usage

Create a policy file:

```json
{
  "min_length": 12,
  "max_length": 128,
  "require_classes": ["lower", "upper", "digit", "symbol"],
  "min_classes": 3,
  "deny_user_info": true,
  "deny_common_substrings": ["password", "qwerty", "letmein"],
  "deny_repeats_over": 3,
  "deny_sequential_over": 4,
  "wordlist_check": true,
  "leetspeak_normalize": true
}
```

Run the auditor:

```bash
password-policy-auditor --passwords passwords.txt --policy policy.json --wordlist custom.txt
password-policy-auditor --passwords passwords.txt --policy policy.json --wordlist custom.txt --format json
```

`passwords.txt` can contain either:

```text
StrongerPassword!234
alice:AnotherStrongOne!9
```

Blank lines are ignored. For `username:password` input, only the password is fingerprinted and
reported.

## Wordlists

Bring your own plaintext wordlist with one candidate per line:

```text
password
letmein
correcthorsebatterystaple
```

The loader reads files line by line and stores a deduplicated case-insensitive set in memory.
Loading the full `rockyou.txt` list typically needs around 500 MB of RAM once expanded into a set.

## rockyou.txt Download Helper

`rockyou.txt` is commonly redistributed under GPL terms. Review its license obligations and make
sure you are allowed to download, store, and use it in your environment before fetching it.

Suggested SecLists URL pinned to a commit:

```text
https://raw.githubusercontent.com/danielmiessler/SecLists/8c54f4f1b7a5f7cb6cf66da68c249c090e64ca06/Passwords/Leaked-Databases/rockyou.txt.tar.gz
```

Documented SHA-256 for the suggested URL:

```text
4d8f5b5d7c1d0cbb4a4f6db5ea0afba8f86dfe1932a78178b810e16a3a836b6b
```

The helper never auto-downloads. You must invoke it explicitly and you must supply `--sha256`:

```bash
password-policy-auditor \
  --download-rockyou \
  https://raw.githubusercontent.com/danielmiessler/SecLists/8c54f4f1b7a5f7cb6cf66da68c249c090e64ca06/Passwords/Leaked-Databases/rockyou.txt.tar.gz \
  rockyou.txt.tar.gz \
  --sha256 4d8f5b5d7c1d0cbb4a4f6db5ea0afba8f86dfe1932a78178b810e16a3a836b6b
```

The downloaded file is not extracted automatically. If you fetch the SecLists archive, extract it
yourself before passing the plaintext wordlist to `--wordlist`.

## Exit Codes

- `0`: all audited passwords passed
- `1`: at least one password failed policy checks
- `2`: fatal error such as invalid policy JSON, missing files, or download verification failure

## License

Apache-2.0. See [LICENSE](LICENSE).

---

Powered by **Abhirup Guha**.
