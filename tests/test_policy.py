import json

import pytest

from password_policy_auditor.policy import PolicyError, load_policy, policy_from_dict


def test_load_policy_uses_defaults_for_missing_fields(local_tmp_path):
    policy_path = local_tmp_path / "policy.json"
    policy_path.write_text(
        json.dumps(
            {
                "min_length": 14,
                "require_classes": ["lower", "digit"],
                "deny_common_substrings": ["admin"],
            }
        ),
        encoding="utf-8",
    )

    policy = load_policy(policy_path)

    assert policy.min_length == 14
    assert policy.max_length == 128
    assert policy.require_classes == ("lower", "digit")
    assert policy.min_classes == 3
    assert policy.deny_common_substrings == ("admin",)


def test_policy_rejects_unknown_keys():
    with pytest.raises(PolicyError, match="unknown policy keys"):
        policy_from_dict({"require_classes": [], "deny_common_substrings": [], "bogus": True})


def test_policy_rejects_invalid_ranges_and_classes():
    with pytest.raises(PolicyError, match="max_length must be >= 20"):
        policy_from_dict(
            {
                "require_classes": [],
                "deny_common_substrings": [],
                "min_length": 20,
                "max_length": 10,
            }
        )

    with pytest.raises(PolicyError, match="invalid require_classes"):
        policy_from_dict({"require_classes": ["emoji"], "deny_common_substrings": []})


def test_policy_rejects_non_string_required_classes():
    with pytest.raises(PolicyError, match="require_classes must contain strings"):
        policy_from_dict({"require_classes": [1], "deny_common_substrings": []})
