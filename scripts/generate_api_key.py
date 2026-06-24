#!/usr/bin/env python3
"""Generate a cyberplatform API key.

Usage::

    python scripts/generate_api_key.py
    python scripts/generate_api_key.py --prefix myservice
    python scripts/generate_api_key.py --prefix myservice --count 3

The script generates cryptographically secure API keys in the format::

    <prefix>_<52-character-base62-token>

This format allows the platform to identify the key prefix from the first
few characters of the value (useful for logs and audit trails) without
exposing the full secret.

The generated key string must be stored as the value of ``SECURITY_API_KEY``
in your ``.env`` file or secret manager.  It is printed to stdout once and
is never stored by this script.
"""

from __future__ import annotations

import argparse
import secrets
import string
import sys


_BASE62_ALPHABET = string.ascii_letters + string.digits  # a-z A-Z 0-9


def generate_api_key(prefix: str = "cp", token_length: int = 52) -> str:
    """Generate a single cryptographically secure platform API key.

    Args:
        prefix: Short human-readable prefix (no underscores).
        token_length: Length of the random token segment (default 52).

    Returns:
        API key string in the format ``<prefix>_<token>``.
    """
    token = "".join(secrets.choice(_BASE62_ALPHABET) for _ in range(token_length))
    return f"{prefix}_{token}"


def generate_webhook_secret(length: int = 64) -> str:
    """Generate a random webhook signing secret (hex string).

    Args:
        length: Number of random bytes (default 64 → 128 hex chars).

    Returns:
        Hex-encoded random bytes suitable for HMAC-SHA256 signing.
    """
    return secrets.token_hex(length)


def main() -> None:  # pragma: no cover
    parser = argparse.ArgumentParser(
        description="Generate cyberplatform API keys and webhook secrets.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    parser.add_argument(
        "--prefix",
        default="cp",
        help="Key prefix (default: cp)",
    )
    parser.add_argument(
        "--count",
        type=int,
        default=1,
        help="Number of keys to generate (default: 1)",
    )
    parser.add_argument(
        "--webhook-secret",
        action="store_true",
        help="Also generate a webhook signing secret",
    )
    parser.add_argument(
        "--token-length",
        type=int,
        default=52,
        help="Length of the random token segment (default: 52)",
    )
    args = parser.parse_args()

    if args.count < 1 or args.count > 100:
        print("ERROR: --count must be between 1 and 100", file=sys.stderr)
        sys.exit(1)

    print(f"\n{'─' * 60}")
    print("  Cyberplatform API Key Generator")
    print(f"{'─' * 60}\n")

    for i in range(args.count):
        key = generate_api_key(prefix=args.prefix, token_length=args.token_length)
        label = f"API Key {i + 1}" if args.count > 1 else "API Key"
        print(f"  {label}:")
        print(f"    {key}\n")

    if args.webhook_secret:
        secret = generate_webhook_secret()
        print(f"  Webhook Secret:")
        print(f"    {secret}\n")

    print("  ⚠  Store these values securely. They cannot be recovered.")
    print(f"{'─' * 60}\n")


if __name__ == "__main__":
    main()
