from __future__ import annotations

import pytest

from sentinelx.security.passwords import hash_password, verify_password


def test_password_hash_and_verify() -> None:
    h = hash_password("ChangeMeNow123!")
    assert h != "ChangeMeNow123!"
    assert verify_password(h, "ChangeMeNow123!") is True
    assert verify_password(h, "wrong") is False


def test_password_min_length() -> None:
    with pytest.raises(ValueError):
        hash_password("short")
