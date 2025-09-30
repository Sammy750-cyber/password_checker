# tests/test_checker.py
import pytest
from password_checker import PasswordChecker

def test_entropy_and_basic():
    c = PasswordChecker(common_wordlist=["password", "admin"])
    r = c.evaluate("password")
    assert r["password_len"] == 8
    assert "password" in r["dictionary_matches"]
    assert r["rating"] in ("Very Weak", "Weak")

def test_strong_password():
    c = PasswordChecker()
    r = c.evaluate("x8@T#9wL!2mPqZ")
    assert r["score"] >= 80
    assert r["rating"] == "Strong"

def test_sequence_detection():
    c = PasswordChecker()
    r = c.evaluate("abcd1234")
    assert r["has_sequence"] is True
