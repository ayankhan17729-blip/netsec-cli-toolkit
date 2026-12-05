# Networking & Cybersecurity Foundations Toolkit (Python & C)

A collection of beginner-friendly, **defensive** cybersecurity and networking utilities written in **Python 3** and **C** for educational study and baseline security checks.

> **Scope Note:** All tools in this repository are strictly defensive/offline analyzers intended for learning and validating good security hygiene.

## Modules

### 1. Password Strength & Entropy Auditor (`python/password_auditor.py`)
Evaluates password length, character class diversity (lowercase, uppercase, digits, symbols), estimated pool entropy bits, repeated characters, and common sequential patterns.
```bash
python python/password_auditor.py "S3cure!Pass#2026"
```

### 2. HTTP Security Header & IPv4 Classifier (`python/network_header_audit.py`)
- Grades HTTP response headers against baseline security best practices (`Strict-Transport-Security`, `Content-Security-Policy`, `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`).
- Validates IPv4 syntax and classifies addresses (`Private RFC 1918`, `Loopback`, `Link-Local`, or `Public`).
```bash
python python/network_header_audit.py --ip 192.168.1.25
python python/network_header_audit.py --headers-json '{"Strict-Transport-Security":"max-age=31536000","X-Content-Type-Options":"nosniff"}'
```

### 3. IPv4 CIDR Subnet Helper (`c/subnet_helper.c`)
Clean C CLI utility that takes an IPv4 address and CIDR prefix (`/0` to `/32`) and prints the Subnet Mask, Network Address, Broadcast Address, First/Last Usable Host, and Usable Host Count.
```bash
gcc c/subnet_helper.c -o subnet_helper
./subnet_helper 192.168.1.10 24
```
Sample output:
```text
IPv4 Address   : 192.168.1.10/24
Subnet Mask    : 255.255.255.0
Network Addr   : 192.168.1.0
Broadcast Addr : 192.168.1.255
First Usable   : 192.168.1.1
Last Usable    : 192.168.1.254
Usable Hosts   : 254
```

## Run Unit Tests
```bash
python -m unittest discover -s tests -v
```
