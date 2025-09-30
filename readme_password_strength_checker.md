# Password Strength Checker

A simple, privacy-first **Password Strength Checker** implemented in Python. The tool evaluates password strength using length, character classes, entropy estimates, pattern detection, and optional dictionary and HaveIBeenPwned (HIBP) breach checks (k-anonymity). It is designed as a reusable library plus a small CLI wrapper.

> ⚠️ **Privacy note:** The tool never sends full plaintext passwords to external services. If HIBP integration is enabled, the implementation uses the HIBP k-anonymity `/range` API and only sends the first 5 characters of the SHA1 hash.

---

## Features

- Object-oriented `PasswordChecker` class with an easy-to-use API
- Entropy estimation (Shannon bits)
- Character class count (lowercase, uppercase, digits, symbols)
- Detection for common weak patterns: repeated substrings and sequential characters
- Optional dictionary-word detection (provide your own wordlist)
- Optional HaveIBeenPwned (HIBP) integration using k-anonymity (no plaintext sent)
- CLI wrapper for interactive use
- Unit tests (pytest) example included

---

## Installation

Create a virtual environment and install dependencies:

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

`requirements.txt` (suggested):
```
requests
pytest
```

> The `requests` dependency is only required if you enable HIBP checking.

---

## Files

- `password_checker.py` — main library (class `PasswordChecker`)
- `cli.py` — simple command-line wrapper for interactive evaluation
- `tests/test_checker.py` — example pytest tests
- `small_wordlist.txt` (optional) — example wordlist for dictionary checks
- `requirements.txt` — dependencies

---

## Usage

### As a library

```py
from password_checker import PasswordChecker

# Optional: load a wordlist (list of lowercase words)
wordlist = ["password", "admin", "welcome"]
checker = PasswordChecker(common_wordlist=wordlist, hibp_enabled=False)

report = checker.evaluate("S3cure!Passw0rd")
print(report)
```

`evaluate()` returns a dictionary containing:
- `password_len`: int
- `char_classes`: int (1–4)
- `entropy_bits`: float
- `has_sequence`: bool
- `is_repeated_pattern`: bool
- `dictionary_matches`: list[str]
- `hibp`: {enabled: bool, pwned: bool, count: int}
- `score`: int (0–100)
- `rating`: str (Very Weak / Weak / Good / Strong)
- `reasons`: list[str]


### CLI

Run the interactive CLI to evaluate a password (it will not echo the password):

```bash
python3 cli.py --wordlist small_wordlist.txt --hibp
```

If you enable `--hibp`, the tool will perform a k-anonymity query to HIBP to check whether the password appears in public breaches.

---

## HIBP (HaveIBeenPwned) integration

- Uses the Pwned Passwords `range` endpoint: `https://api.pwnedpasswords.com/range/{first5}`.
- The code computes the SHA1 hash of the password locally, sends only the first 5 hex characters, and checks returned suffixes for matches.
- To reduce repeated network lookups during bulk checks, implement caching (e.g., `requests_cache` or a simple file/sqlite cache) for SHA1 prefixes.
- Respect rate limits and avoid automated high-frequency queries.

---

## Testing

Run the included pytest tests:

```bash
pytest -q
```

Add more unit tests to cover edge cases, HIBP caching, and CLI behaviors.

---

## Security & Privacy Best Practices

- **Never** log or persist plaintext passwords. If you store examples for debugging or telemetry, store **only hashes**.
- For any UI (web or desktop) ensure TLS/HTTPS and do not transmit passwords to third-party services except via privacy-preserving APIs like HIBP's k-anonymity.
- Provide an offline mode (HIBP disabled) and clearly document privacy implications for users.

---

## Next steps & enhancements

- Integrate `zxcvbn` for a stronger, user-friendly scoring model.
- Add HIBP prefix caching to reduce network calls.
- Add keyboard-pattern detection (qwerty sequences), leetspeak normalization, and NIST-compliant heuristics.
- Provide a lightweight web UI (Streamlit/Flask) — be extremely careful with password handling and never store plaintext.
- Package as an installable Python package with `pyproject.toml` / `setup.py`.

Feel free to implement any of the above features, if done that, run the following command:

```bash
    git add .
    git commit -m "commit message"
    git push -u origin main
```

---

## License

This project is provided under the MIT License. See `LICENSE` for details.

---

## Acknowledgements

Inspired by community password strength guidance and privacy-first practices. HIBP k-anonymity design is credited to Troy Hunt and the HaveIBeenPwned project.

---
