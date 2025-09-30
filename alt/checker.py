import math
from zxcvbn import zxcvbn

# Load dictionary of weak/common words
with open("common_words.txt") as f:
    COMMON_WORDS = set(word.strip().lower() for word in f)

def calculate_entropy(password):
    """Estimate entropy in bits."""
    charset = 0
    if any(c.islower() for c in password):
        charset += 26
    if any(c.isupper() for c in password):
        charset += 26
    if any(c.isdigit() for c in password):
        charset += 10
    if any(not c.isalnum() for c in password):
        charset += 32  # Approx symbols
    if charset == 0:
        return 0
    return round(len(password) * math.log2(charset), 2)

def check_password(password):
    """Run custom + zxcvbn checks and return results."""
    results = {}

    # --- Custom checks ---
    results["length"] = len(password) >= 12
    results["entropy_bits"] = calculate_entropy(password)
    results["contains_common_word"] = any(word in password.lower() for word in COMMON_WORDS)

    # --- zxcvbn check ---
    zxcvbn_result = zxcvbn(password)
    results["zxcvbn_score"] = zxcvbn_result["score"]
    results["zxcvbn_feedback"] = zxcvbn_result["feedback"]
    results["crack_times"] = zxcvbn_result["crack_times_display"]

    return results

if __name__ == "__main__":
    pwd = input("Enter a password to check: ")
    analysis = check_password(pwd)

    print("\n--- Password Analysis ---")
    print(f"Length OK (>=12): {analysis['length']}")
    print(f"Entropy: {analysis['entropy_bits']} bits")
    print(f"Contains common word: {analysis['contains_common_word']}")
    print(f"zxcvbn score (0-4): {analysis['zxcvbn_score']}")
    print(f"Feedback: {analysis['zxcvbn_feedback']}")
    print(f"Crack times: {analysis['crack_times']}")
