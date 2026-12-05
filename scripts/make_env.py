#!/usr/bin/env python3
"""Creates .env from .env.example and fills every CHANGE_ME with a random
secret. Works on Windows, macOS and Linux. Never overwrites an existing .env.

Usage (from the project root):  python scripts/make_env.py
"""
import secrets
import string
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
EXAMPLE = ROOT / ".env.example"
TARGET = ROOT / ".env"

ALPHABET = string.ascii_letters + string.digits


def token(length: int) -> str:
    return "".join(secrets.choice(ALPHABET) for _ in range(length))


GENERATORS = {
    "POSTGRES_PASSWORD": lambda: token(24),
    "JWT_SECRET": lambda: token(64),
    "ADMIN_PASSWORD": lambda: token(16),
    "INGEST_API_KEY": lambda: token(40),
}


def main() -> int:
    if TARGET.exists():
        print(".env already exists - leaving it untouched.")
        print("Delete it first if you want a fresh one.")
        return 0

    values: dict[str, str] = {}
    lines = []

    for line in EXAMPLE.read_text().splitlines():
        stripped = line.strip()
        if stripped and not stripped.startswith("#") and "=" in stripped:
            key, _, value = stripped.partition("=")
            if value.startswith("CHANGE_ME"):
                value = GENERATORS[key]()
            values[key] = value
            line = f"{key}={value}"
        lines.append(line)

    TARGET.write_text("\n".join(lines) + "\n")

    print("Created .env with fresh random secrets.\n")
    print("Sign in with:")
    print(f"  email:    {values['ADMIN_EMAIL']}")
    print(f"  password: {values['ADMIN_PASSWORD']}")
    print("\nThese are also saved in .env - keep that file private.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
