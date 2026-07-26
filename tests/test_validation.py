from __future__ import annotations

from pathlib import Path

import pytest

import forgehand.validation as validation


@pytest.mark.parametrize("abi", [1, 2])
def test_landlock_installer_rejects_abi_without_truncate_mediation(
    abi: int,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    monkeypatch.setattr(validation, "_landlock_abi", lambda: abi)
    with pytest.raises(OSError, match="ABI 3 or newer"):
        validation._install_filesystem_landlock(tmp_path, tmp_path)


def test_landlock_support_probe_rejects_abi_2(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    validation.filesystem_isolation_supported.cache_clear()
    try:
        monkeypatch.setattr(validation.platform, "system", lambda: "Linux")
        monkeypatch.setattr(validation, "_landlock_abi", lambda: 2)
        assert validation.filesystem_isolation_supported() is False
    finally:
        validation.filesystem_isolation_supported.cache_clear()


def test_landlock_abi_3_handles_but_does_not_allow_truncate() -> None:
    handled, read_only = validation._landlock_rights(3)
    assert handled & validation._LANDLOCK_ACCESS_FS_TRUNCATE
    assert not read_only & validation._LANDLOCK_ACCESS_FS_TRUNCATE
