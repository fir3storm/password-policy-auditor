# SPDX-License-Identifier: Apache-2.0
"""Module entry point for ``python -m password_policy_auditor``."""

from .cli import main

if __name__ == "__main__":
    raise SystemExit(main())
