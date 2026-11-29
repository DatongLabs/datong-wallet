"""Datong Key encoding -- base32 address format, self-contained.

A Datong Key is ``base32(pubkey[32] || checksum[3])``: 35 bytes, 280 bits,
exactly 56 base32 characters with no padding.

The checksum is ``sha256(pubkey)[:3]``, a 1-in-16,777,216 random collision.
That is what makes a mistyped address fail loudly instead of silently sending
funds somewhere else. It is a *detector*, not a repair: recomputing the
checksum over a mistyped key produces a valid checksum for the wrong key.

This is a copy of the address half of ``mvp/codes/keyfmt.py``, kept here so the
public wallet repository is self-contained and runs after a plain clone. The
two can drift, so ``test_datongkey.py`` compares them whenever the chain code
is reachable.

The chain itself never sees this encoding: on-chain, accounts stay 64-char hex.
"""

from __future__ import annotations

import base64
import hashlib

# RFC 4648 base32 alphabet (same as Stellar StrKey).
_B32_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"

PUBKEY_BYTES = 32
CHECKSUM_BYTES = 3
DATONG_CHARS = 56  # 35 bytes = 280 bits = exactly 56 base32 chars, no padding

_HEX_LEN = 64


class KeyFormatError(ValueError):
    """Raised for any malformed key. Never return a partial/empty value."""


def checksum(pubkey: bytes) -> bytes:
    """sha256(pubkey_bytes)[:3]."""
    if len(pubkey) != PUBKEY_BYTES:
        raise KeyFormatError(f"pubkey must be {PUBKEY_BYTES} bytes, got {len(pubkey)}")
    return hashlib.sha256(pubkey).digest()[:CHECKSUM_BYTES]


def pubkey_to_datong(pubkey_hex: str) -> str:
    """64-char hex pubkey -> 56-char Datong Key."""
    pub = _hex_to_bytes(pubkey_hex, "pubkey")
    payload = pub + checksum(pub)
    return base64.b32encode(payload).decode("ascii").rstrip("=")


def datong_to_pubkey(datong_key: str) -> str:
    """56-char Datong Key -> 64-char hex pubkey. Raises KeyFormatError."""
    if not isinstance(datong_key, str):
        raise KeyFormatError(f"Datong key must be a string, got {type(datong_key).__name__}")
    text = datong_key.strip().upper()
    if len(text) != DATONG_CHARS:
        raise KeyFormatError(f"Datong key must be {DATONG_CHARS} chars, got {len(text)}")
    if any(c not in _B32_ALPHABET for c in text):
        bad = next(c for c in text if c not in _B32_ALPHABET)
        raise KeyFormatError(f"Datong key has invalid base32 char {bad!r}")
    try:
        raw = base64.b32decode(text)
    except Exception as exc:  # noqa: BLE001 - re-raised with a readable reason
        raise KeyFormatError(f"Datong key is not valid base32: {exc}") from exc
    if len(raw) != PUBKEY_BYTES + CHECKSUM_BYTES:
        raise KeyFormatError(
            f"Datong key must decode to {PUBKEY_BYTES + CHECKSUM_BYTES} bytes, "
            f"got {len(raw)}"
        )
    pub, given = raw[:PUBKEY_BYTES], raw[PUBKEY_BYTES:]
    if checksum(pub) != given:
        raise KeyFormatError(
            f"Datong key checksum mismatch (expected {checksum(pub).hex()}, "
            f"got {given.hex()}) -- the key was mistyped"
        )
    return raw[:PUBKEY_BYTES].hex()


def _hex_to_bytes(value: str, what: str) -> bytes:
    if not isinstance(value, str):
        raise KeyFormatError(f"{what} must be a string, got {type(value).__name__}")
    text = value.strip().lower()
    if text.startswith("0x"):
        text = text[2:]
    if len(text) != _HEX_LEN:
        raise KeyFormatError(f"{what} must be {_HEX_LEN} hex chars, got {len(text)}")
    try:
        raw = bytes.fromhex(text)
    except ValueError as exc:
        raise KeyFormatError(f"{what} is not valid hex: {exc}") from exc
    return raw