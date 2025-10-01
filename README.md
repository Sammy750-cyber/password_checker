# Password Strength Checker

A simple, privacy-first **Password Strength Checker** implemented in Python. The tool evaluates password strength using length, character classes, entropy estimates, pattern detection, and optional dictionary and HaveIBeenPwned (HIBP) breach checks (k-anonymity). It is designed as a reusable library plus a small CLI wrapper.

> ⚠️ **Privacy note:** The tool never sends full plaintext passwords to external services. If HIBP integration is enabled, the implementation uses the HIBP k-anonymity `/range` API and only sends the first 5 characters of the SHA1 hash.

![alt text](screenshots/test1.png)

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

`requirements.txt`:
```
requests
pytest
zxcvbn
```

> The `requests` dependency is only required if you enable HIBP checking. Make sure to install zxcvbn because it doesn't come preinstalled in python

---

## Files

- `password_checker.py` — main library (class `PasswordChecker`)
- `main.py` — simple command-line wrapper for interactive evaluation and also the entry point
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
- `zxcvbn`: {enabled: bool, analysis}
- `score`: int (0–100)
- `rating`: str (Very Weak / Weak / Good / Strong)
- `reasons`: list[str]


### CLI

Run the interactive CLI to evaluate a password (it will not echo the password):

```bash
python3 main.py --wordlist small_wordlist.txt --hibp --zxcvbn
```

![include a screenshot tomorrow:::::](screenshots/test2.png)

If you enable `--hibp`, the tool will perform a k-anonymity query to HIBP to check whether the password appears in public breaches and if you enable `zxcvbn`, the tool will use zxcvbn built-in in algorithm to evaluate the password and return a response which in `json` format.

---

## HIBP (HaveIBeenPwned) integration

- Uses the Pwned Passwords `range` endpoint: `https://api.pwnedpasswords.com/range/{first5}`.
- The code computes the SHA1 hash of the password locally, sends only the first 5 hex characters, and checks returned suffixes for matches. That way it ensures that your password doesn't get exposed or shared to the external sources.
- Respect rate limits and avoid automated high-frequency queries.

---

## Testing
![screenshot1 (without flags) <br>](screenshots/test_no_switch.png)
This uses a custom algorithm to evalute the password, and returns response based on it.

![with wordlist](screenshots/test_wordlist.png)
With a custom word list specified, it checks through the wordlist for a possible match and return `True` if found and `False` otherwise.

![using switches](screenshots/test2.png)
Makes an API call to HIBP (HaveIBeenPawned) and returns response if found in data breach, `Zxcvbn` as i said earlier uses built-in algorithm to evaluate the password.

---

## Security & Privacy Best Practices

- **Never** log or persist plaintext passwords. If you store examples for debugging or telemetry, store **only hashes**.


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

## Credits

If you enjoyed using this tool, don't forget to leave a star. Follow for more tools like this.
