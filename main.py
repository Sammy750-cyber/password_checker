import argparse
from getpass import getpass
from password_checker import PasswordChecker
import sys
import time

def load_wordlist(path: str):
    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as f:
            return [w.strip() for w in f if w.strip()]
    except Exception:
        return []
    
# print dashes
def print_dash(char="*"):
    print(str(char)*30)

def main():
    p = argparse.ArgumentParser(description="Password strength checker")
    p.add_argument("--wordlist", help="path to a wordlist for dictionary checks", default=None)
    p.add_argument("--hibp", action="store_true", help="enable HaveIBeenPwned check")
    p.add_argument("--zxcvbn", action="store_true", help="Zxcvbn (optional), use for more integrity checks")
    args = p.parse_args()

    wordlist = []
    if args.wordlist:
        wordlist = load_wordlist(args.wordlist)

    checker = PasswordChecker(common_wordlist=wordlist, hibp_enabled=args.hibp,zxcvbn_enabled=args.zxcvbn)

    # get password without echo
    print_dash()
    print_dash()
    pw = getpass("Enter password to evaluate: ")
    print_dash()
    report = checker.evaluate(pw)

    print("\nResult:")
    print(f"Length: {report['password_len']}")
    print(f"Character classes: {report['char_classes']}")
    print(f"Keyboard patterns: {report["follows_keyboard_patterns"]}")
    print(f"Entropy (bits): {report['entropy_bits']}")
    print(f"Score: {report['score']} ({report['rating']})")
    print_dash()
    if report["dictionary_matches"]:
        print("Dictionary matches:", report["dictionary_matches"])
        print_dash("-")
    if report["hibp"]["enabled"]:
        if report["hibp"]["pwned"]:
            print(f"*** Breached: seen {report['hibp']['count']} times (HIBP) ***")
            print_dash("-")
        else:
            print("Not found in HIBP (or network failed)")
            print_dash("-")

    if report["reasons"]:
        print("Notes:")
        for r in report["reasons"]:
            print(" -", r)
        print_dash("-")
    
    if report["zxcvbn"]["enabled"]:
        analysis = report["zxcvbn"]["analysis"]
        print("\n--- Password Analysis ZXCVBN---")
        print(f"zxcvbn score (0-4): {analysis['zxcvbn_score']}")
        print(f"Feedback: {analysis['zxcvbn_feedback']}")
        print(f"Crack times: {analysis['crack_times']}")
        
    print("\n\n")

if __name__ == "__main__":
    while True:
        try:
            main()
        except KeyboardInterrupt:
            print("\nOperation terminated.")
            time.sleep(1)
            sys.exit(1)
