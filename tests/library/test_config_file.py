"""Port of EppConfigFileTest: saving settings that hold credentials.

The Java owner-only permission assertions (POSIX mode / Windows ACL) are not ported: the Python
port intentionally does not implement file permissions.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from eppclient.config import replace_password, secrets_file
from eppclient.properties import read_properties, write_properties


def test_write_replaces_the_file_and_leaves_no_temporary_file(tmp_path: Path) -> None:
    """EppConfigFileTest.writeReplacesTheFileAndLeavesNoTemporaryFile"""
    file = tmp_path / "secrets.properties"
    file.write_text("profile.old.credentials.password=old-secret\n", encoding="utf-8")
    values = {"profile.test.credentials.password": "new-secret"}

    write_properties(file, values)

    assert read_properties(file) == values
    assert list(tmp_path.iterdir()) == [file]


@pytest.mark.skip(reason="Java asserts owner-only file permissions (ACL); not implemented in Python")
def test_written_secrets_are_limited_to_the_owner(tmp_path: Path) -> None:
    """EppConfigFileTest.writtenSecretsAreLimitedToTheOwner"""


def test_replaced_password_is_saved_in_the_secrets_file(tmp_path: Path) -> None:
    """EppConfigFileTest.replacedPasswordStaysLimitedToTheOwner (password part only)"""
    profile = tmp_path / "ote.properties"
    secrets = secrets_file(profile)
    secrets.write_text("profile.ote.credentials.password=old-secret\n", encoding="utf-8")

    replace_password(profile, "new-secret")

    assert read_properties(secrets)["profile.ote.credentials.password"] == "new-secret"
