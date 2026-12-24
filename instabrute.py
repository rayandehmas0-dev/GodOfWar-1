#!/usr/bin/env python3
"""Local-only password strength auditor. Never sends or stores the password."""

from getpass import getpass
import math
import re
import sys

COMMON_PASSWORDS = {
    "password", "password123", "123456", "123456789", "qwerty",
    "admin", "letmein", "welcome", "iloveyou", "azerty",
}


def analyze_password(password: str) -> dict:
    """Return a heuristic assessment without retaining the supplied password."""
    if not isinstance(password, str):
        raise TypeError("password must be a string")

    length = len(password)
    pool = 0
    if re.search(r"[a-z]", password):
        pool += 26
    if re.search(r"[A-Z]", password):
        pool += 26
    if re.search(r"[0-9]", password):
        pool += 10
    if re.search(r"[^A-Za-z0-9]", password):
        pool += 32

    entropy = length * math.log2(pool) if pool else 0.0
    findings = []

    if length < 12:
        findings.append("Use at least 12 characters; 16 or more is preferable.")
    if pool < 3:
        findings.append("Use a broader mix of character types, or choose a longer passphrase.")
    if password.lower() in COMMON_PASSWORDS:
        findings.append("This is a commonly used weak password.")
    if re.search(r"(.)\\1{3,}", password):
        findings.append("Avoid long runs of the same character.")
    if re.search(r"(0123|1234|2345|3456|4567|5678|6789|abcd|qwerty)", password.lower()):
        findings.append("Avoid predictable keyboard or numeric sequences.")
    if re.fullmatch(r"[a-zA-Z]+|[0-9]+", password):
        findings.append("Avoid using only letters or only digits.")

    score = min(100, int(entropy * 1.25))
    if length < 8:
        score = min(score, 20)
    elif length < 12:
        score = min(score, 45)
    if password.lower() in COMMON_PASSWORDS:
        score = min(score, 10)
    if findings:
        score = min(score, 75)

    if score < 25:
        rating = "Very weak"
    elif score < 50:
        rating = "Weak"
    elif score < 70:
        rating = "Moderate"
    elif score < 85:
        rating = "Strong"
    else:
        rating = "Very strong"

    if not findings:
        findings.append("No obvious weak patterns were detected by these basic checks.")

    return {
        "score": score,
        "rating": rating,
        "estimated_entropy_bits": round(entropy, 1),
        "findings": findings,
    }


def main() -> int:
    print("Instabrute — local defensive password audit")
    print("Only assess a password you own or are authorized to review.")
    print("Input is hidden and is not saved or transmitted.\n")

    try:
        password = getpass("Enter password to assess: ")
        if not password:
            print("No password entered.")
            return 2

        result = analyze_password(password)
        # Drop the local reference as soon as analysis is complete.
        password = ""

        print(f"\nRating: {result['rating']} ({result['score']}/100)")
        print(f"Rough character-pool estimate: {result['estimated_entropy_bits']} bits")
        print("Findings:")
        for item in result["findings"]:
            print(f"  - {item}")
        print("\nThis is a heuristic, not a breach check or a security guarantee.")
        return 0
    except (KeyboardInterrupt, EOFError):
        print("\nCancelled.")
        return 130


if __name__ == "__main__":
    sys.exit(main())
