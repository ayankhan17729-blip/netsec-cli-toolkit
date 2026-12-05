"""Defensive HTTP security header grader and IPv4 address classifier."""

import argparse
import ipaddress
import json

SECURITY_HEADERS = {
    "strict-transport-security": "Enforces HTTPS connections (HSTS).",
    "content-security-policy": "Helps prevent XSS and unauthorized script execution.",
    "x-frame-options": "Protects against clickjacking in iframes.",
    "x-content-type-options": "Prevents MIME-type sniffing when set to 'nosniff'.",
    "referrer-policy": "Controls how much referrer information is shared.",
}


def grade_security_headers(headers: dict[str, str]) -> dict:
    """Grade an HTTP response header dictionary on baseline security headers."""
    if not isinstance(headers, dict):
        raise ValueError("Headers must be provided as a dictionary.")

    normalized = {str(k).strip().lower(): str(v).strip() for k, v in headers.items()}
    present = [h for h in SECURITY_HEADERS if h in normalized and normalized[h] != ""]
    missing = [
        {"header": h, "purpose": SECURITY_HEADERS[h]}
        for h in SECURITY_HEADERS
        if h not in present
    ]

    score = round((len(present) / len(SECURITY_HEADERS)) * 100)
    if score >= 80:
        grade = "A"
    elif score >= 60:
        grade = "B"
    elif score >= 40:
        grade = "C"
    else:
        grade = "D"

    return {
        "score_percent": score,
        "grade": grade,
        "present_headers": present,
        "missing_headers": missing,
    }


def classify_ipv4(ip_text: str) -> dict:
    """Validate an IPv4 address and classify its network scope."""
    try:
        addr = ipaddress.IPv4Address(ip_text.strip())
    except ipaddress.AddressValueError as exc:
        return {"valid": False, "input": ip_text, "error": str(exc)}

    if addr.is_loopback:
        scope = "Loopback (127.0.0.0/8)"
    elif addr.is_link_local:
        scope = "Link-Local (169.254.0.0/16)"
    elif addr.is_private:
        scope = "Private (RFC 1918)"
    elif addr.is_multicast:
        scope = "Multicast"
    else:
        scope = "Public / Global"

    return {
        "valid": True,
        "ip": str(addr),
        "scope": scope,
        "is_private": addr.is_private,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Audit HTTP security headers or classify an IPv4 address.")
    parser.add_argument("--ip", help="IPv4 address to validate and classify.")
    parser.add_argument("--headers-json", help="JSON object of HTTP response headers.")
    args = parser.parse_args()

    output = {}
    if args.ip:
        output["ipv4_check"] = classify_ipv4(args.ip)
    if args.headers_json:
        output["header_audit"] = grade_security_headers(json.loads(args.headers_json))
    if not output:
        parser.print_help()
        return

    print(json.dumps(output, indent=2))


if __name__ == "__main__":
    main()
