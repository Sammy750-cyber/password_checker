# password_checker.py
"""
Password Strength Checker
- OOP design: PasswordChecker class
- Entropy estimate, dictionary checks, simple pattern detection
- Optional HaveIBeenPwned lookup (k-anonymity)
"""

from __future__ import annotations
import math
import re
import hashlib
import requests     # optional; used only if hibp is enabled
from typing import Tuple, List, Optional
# from zxcvbn import zxcvbn # import later tomorrow

# -------------------------
# Helper functions
# -------------------------
def shannon_entropy(password: str) -> float:
    """Estimate Shannon entropy (bits) of a password string."""
    if not password:
        return 0.0
    # frequency of each character
    freq = {}
    for ch in password:
        freq[ch] = freq.get(ch, 0) + 1
    entropy = 0.0
    length = len(password)
    for count in freq.values():
        p = count / length
        entropy -= p * math.log2(p)
    return entropy * length  # bits

def has_sequence(password: str, seq_len: int = 3) -> bool:
    """Detect simple increasing/decreasing sequences of letters or digits."""
    s = password.lower()
    # check ascii sequences
    for i in range(len(s) - seq_len + 1):
        chunk = s[i:i+seq_len]
        # only letters or digits
        if chunk.isalpha() or chunk.isdigit():
            # check ascending
            ords = [ord(c) for c in chunk]
            if all(ords[i]+1 == ords[i+1] for i in range(len(ords)-1)):
                return True
            if all(ords[i]-1 == ords[i+1] for i in range(len(ords)-1)):
                return True
    return False

def is_repeated_pattern(password: str) -> bool:
    """Detect if password is short repeated pattern, e.g. 'abcabc' or 'aaaa'."""
    if len(password) < 4:
        return False
    # try to find a substring that repeats to form password
    for size in range(1, len(password)//2 + 1):
        if len(password) % size == 0:
            if password == password[:size] * (len(password)//size):
                return True
    return False

def is_keyboard_pattern(password: str) -> bool:
    """Detect if a password follows the keyboard pattern"""
    keyboard_chars = "1234567890qwertyuiopasdfghjklzxcvbnm!@#$%^&*()"
    if password.lower() in keyboard_chars.lower():
        return True
    return False


# -------------------------
# Main class
# -------------------------
class PasswordChecker:
    def __init__(self,
                 min_length: int = 8,
                 common_wordlist: Optional[List[str]] = None,
                 hibp_enabled: bool = False,zxcvbn_enabled: bool = False,
                 hibp_rate_limit_sleep: float = 1.5):
        """
        common_wordlist: list of lowercase words to check for direct dictionary matches or substrings.
        hibp_enabled: if True, will query HaveIBeenPwned (requires network).
        hibp_rate_limit_sleep: simple throttle (seconds) if needed.
        """
        self.min_length = min_length
        self.wordlist = set(w.lower() for w in (common_wordlist or []))
        self.hibp_enabled = hibp_enabled
        self.zxcvbn_enabled = zxcvbn_enabled
        self.hibp_sleep = hibp_rate_limit_sleep

    # ---------- core checks ----------
    def _char_classes(self, password: str) -> int:
        """Return how many character classes present: lower, upper, digits, symbols"""
        classes = 0
        if re.search(r"[a-z]", password): classes += 1
        if re.search(r"[A-Z]", password): classes += 1
        if re.search(r"\d", password): classes += 1
        if re.search(r"[^\w\s]", password): classes += 1  # symbols (non-word)
        return classes

    def _dictionary_check(self, password: str) -> Tuple[bool, List[str]]:
        """Return whether password contains dictionary words and which ones (lowercased)."""
        found = []
        pw = password.lower()
        for w in self.wordlist:
            if len(w) < 3:  # skip tiny words
                continue
            if w in pw:
                found.append(w)
        return (len(found) > 0, found)

    def _hibp_check(self, password: str) -> Tuple[bool, int]:
        """
        Check HIBP Pwned Passwords API using k-anonymity.
        Returns (pwned: bool, count: int)
        count is number of occurrences found (0 if not found). Does not send full password.
        """
        if not self.hibp_enabled:
            return (False, 0)
        # SHA1 hash of password (uppercase hex)
        sha1 = hashlib.sha1(password.encode("utf-8")).hexdigest().upper()
        prefix, suffix = sha1[:5], sha1[5:]
        url = f"https://api.pwnedpasswords.com/range/{prefix}"
        try:
            resp = requests.get(url, timeout=5)
            if resp.status_code != 200:
                return (False, 0)
            # resp returns lines like: "005C3...:12345"
            for line in resp.text.splitlines():
                parts = line.split(":")
                if len(parts) != 2:
                    continue
                if parts[0] == suffix:
                    count = int(parts[1])
                    return (True, count)
            return (False, 0)
        except Exception:
            # network issues: fail-safe and return not pwned (but note in result)
            return (False, 0)
        
    # Implementing zxcvbn for integrity checks (optional for now)
    def _check_password_zxcvbn(self, password: str) -> List[str]:
        """Run custom + zxcvbn checks and return results."""
        results = {}

        # --- zxcvbn check ---
        zxcvbn_result = zxcvbn(password)
        results["zxcvbn_score"] = zxcvbn_result["score"]
        results["zxcvbn_feedback"] = zxcvbn_result["feedback"]
        results["crack_times"] = zxcvbn_result["crack_times_display"]

        return results

    # ---------- public API ----------
    def evaluate(self, password: str) -> dict:
        """Evaluate the password and return a detailed report dictionary."""
        report = {
            "password_len": len(password),
            "char_classes": self._char_classes(password),
            "entropy_bits": round(shannon_entropy(password), 2),
            "has_sequence": has_sequence(password),
            "is_repeated_pattern": is_repeated_pattern(password),
            "dictionary_matches": [],
            "follows_keyboard_patterns":is_keyboard_pattern(password),
            "hibp": {"enabled": self.hibp_enabled, "pwned": False, "count": 0},
            "zxcvbn":{"enabled": self.zxcvbn_enabled},
            "score": 0,
            "rating": "",
            "reasons": []
        }

        # basic checks and scoring
        score = 0
        if report["password_len"] >= self.min_length:
            score += 20
        else:
            report["reasons"].append(f"Length < minimum ({self.min_length})")

        # length bonus for >12, >16
        if report["password_len"] >= 12:
            score += 10
        if report["password_len"] >= 16:
            score += 10

        # char class scoring
        score += report["char_classes"] * 10  # up to 40

        # entropy contribution (normalized, cap)
        e = report["entropy_bits"]
        # map entropy bits to 0-20: 0 bits->0, 60bits+ ->20
        e_score = min(20, int((e / 60) * 20))
        score += e_score

        # deductions for bad patterns
        if report["has_sequence"]:
            score -= 15
            report["reasons"].append("Contains sequential characters (abc/123)")
        if report["is_repeated_pattern"]:
            score -= 20
            report["reasons"].append("Repeating pattern detected (e.g., 'abcabc' or 'aaaa')")

        # dictionary check
        dict_found, words = self._dictionary_check(password)
        if dict_found:
            score -= 25
            report["dictionary_matches"] = words
            report["reasons"].append(f"Contains dictionary words: {', '.join(words)}")
        
        if report["follows_keyboard_patterns"]:
            score -= 15
            report["reasons"].append(f"Contains a keyboard pattern.")

        # HIBP check (optional)
        if self.hibp_enabled:
            pwned, count = self._hibp_check(password)
            report["hibp"]["pwned"] = pwned
            report["hibp"]["count"] = count
            if pwned:
                score -= 40
                report["reasons"].append(f"Found in breaches {count} times (HIBP)")
                
        if self.zxcvbn_enabled:
            analysis = self._check_password_zxcvbn(password)
            report["zxcvbn"]["analysis"] = analysis

        # normalize score into 0-100
        score = max(0, min(100, score))
        report["score"] = score

        # rating
        if score >= 80:
            rating = "Strong"
        elif score >= 60:
            rating = "Good"
        elif score >= 40:
            rating = "Weak"
        else:
            rating = "Very Weak"
        report["rating"] = rating

        # final small suggestions if no explicit reasons
        if not report["reasons"]:
            if score < 80:
                report["reasons"].append("Consider increasing length and adding symbols/uppercase/digits")

        return report
