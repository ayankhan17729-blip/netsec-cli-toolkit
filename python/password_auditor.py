"""Defensive password strength and entropy auditor."""

import argparse
import json
import math
import string


def _has_sequence(text: str, min_run: int = 3) -> bool:
    """Detect ascending or descending character sequences like '123' or 'abc'."""
    if len(text) < min_run:
        return False
    lower = text.lower()
    asc_run = 1
    desc_run = 1
    for i in range(1, len(lower)):
        diff = ord(lower[i]) - ord(lower[i - 1])
        asc_run = asc_run + 1 if diff == 1 else 1
        desc_run = desc_run + 1 if diff == -1 else 1
        if asc_run >= min_run or desc_run >= min_run:
            return True
    return False


def _has_repeated_chars(text: str, min_run: int = 3) -> bool:
    """Detect repeated identical characters such as 'aaa' or '111'."""
    run = 1
    for i in range(1, len(text)):
        run = run + 1 if text[i] == text[i - 1] else 1
        if run >= min_run:
            return True
    return False


def audit_password(password: str) -> dict:
    """Analyze a password string and return a structured defensive report."""
    if not isinstance(password, str) or len(password) == 0:
        raise ValueError("Password must be a non-empty string.")

    has_lower = any(c.islower() for c in password)
    has_upper = any(c.isupper() for c in password)
    has_digit = any(c.isdigit() for c in password)
    has_symbol = any(c in string.punctuation or (not c.isalnum() and not c.isspace()) for c in password)

    pool_size = 0
    if has_lower:
        pool_size += 26
    if has_upper:
        pool_size += 26
    if has_digit:
        pool_size += 10
    if has_symbol:
        pool_size += 32

    entropy_bits = round(len(password) * math.log2(pool_size), 2) if pool_size > 0 else 0.0

    warnings = []
    score = 0

    if len(password) >= 12:
        score += 40
    elif len(password) >= 8:
        score += 20
        warnings.append("Use at least 12 characters for stronger protection.")
    else:
        score += 5
        warnings.append("Password is too short (fewer than 8 characters).")

    classes_count = sum([has_lower, has_upper, has_digit, has_symbol])
    score += classes_count * 15

    if _has_sequence(password):
        score -= 15
        warnings.append("Contains sequential characters (e.g., 123 or abc).")
    if _has_repeated_chars(password):
        score -= 15
        warnings.append("Contains 3 or more repeated identical characters.")

    score = max(0, min(100, score))

    if score >= 80:
        rating = "Strong"
    elif score >= 50:
        rating = "Moderate"
    else:
        rating = "Weak"

    return {
        "length": len(password),
        "score": score,
        "rating": rating,
        "entropy_bits": entropy_bits,
        "character_classes": {
            "lowercase": has_lower,
            "uppercase": has_upper,
            "digits": has_digit,
            "symbols": has_symbol,
        },
        "warnings": warnings,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Defensive password strength & entropy auditor.")
    parser.add_argument("password", help="Password string to evaluate locally.")
    args = parser.parse_args()
    print(json.dumps(audit_password(args.password), indent=2))


if __name__ == "__main__":
    main()
