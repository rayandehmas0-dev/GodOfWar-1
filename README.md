# Instabrute

Instabrute is a **local-only defensive password-strength auditor** for passwords you own or are authorized to assess.

## Safety and privacy
- No login attempts, account targeting, credential stuffing, or network requests.
- Passwords are read interactively with hidden terminal input.
- Passwords are never written to disk or included in reports.
- Use only for your own passwords or an explicitly authorized security review.

## Requirements
- Python 3.10+
- Standard library only

## Run
```bash
python3 instabrute.py
```

Run tests:
```bash
python3 -m unittest discover -s tests -v
```

## What it checks
Length, character variety, common weak patterns, repeated characters, and simple sequences. This is a heuristic, not a guarantee that a password has never been exposed. Prefer a unique passphrase and enable multi-factor authentication where available.
