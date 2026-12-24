"""The one place a test asks for the semgrep binary.

A test that runs real semgrep skips where it is not installed: a dev machine, the Windows CI legs.
The Linux CI leg installs a pinned semgrep and sets `AGENTSEC_REQUIRE_SEMGREP=1` on its pytest
step, and there a missing binary FAILS instead. Without that, a dropped install line (or a PATH
change) turns every semgrep rule test back into a skip, and a green run looks the same as before:
a failure that presents as success.
"""
from __future__ import annotations

import os
import shutil

import pytest

REQUIRE_ENV = "AGENTSEC_REQUIRE_SEMGREP"


def semgrep_or_skip() -> str:
    """The semgrep path; skip when it is absent, fail instead when the run requires it."""
    path = shutil.which("semgrep")
    if path is None:
        if os.environ.get(REQUIRE_ENV) == "1":
            pytest.fail(f"{REQUIRE_ENV}=1 but semgrep is not on PATH; the CI install step did not take")
        pytest.skip("semgrep not installed")
    return path
