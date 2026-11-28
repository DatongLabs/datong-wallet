"""SLIP-0010 hierarchical key derivation for the ed25519 curve.

Pure functions, no I/O. This module never reads a seed from disk, never touches
the network and never imports anything from the chain code -- the caller owns
the seed and decides what to do with the derived keys.

Why ed25519 is hardened-only
----------------------------
SLIP-0010 defines child derivation as ``I = HMAC-SHA512(chain, 0x00 || k || i)``
and then takes ``I_L`` as the child private key. For ed25519 the private key is
a scalar multiplied by the base point, and there is no usable point addition
that corresponds to adding ``I_L`` to the parent scalar. Non-hardened derivation
therefore does not exist on this curve -- it is not merely discouraged.

The practical consequence: a BIP-44 style path such as ``m/44'/3888'/0'/0/0``
cannot be implemented here. The last two levels must be hardened as well, which
is exactly what Stellar does with ``m/44'/148'/x'`` (SEP-0005).

Public keys are derived with PyNaCl, which is already a hard dependency of the
project. The import is lazy so that the derivation primitives stay usable in
environments that only need the private half.
"""

from __future__ import annotations

import hashlib
import hmac
import re

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

HARDENED_BIT = 0x80000000
MAX_INDEX = 0xFFFFFFFF

#: HMAC key that separates the SLIP-0010 master key from every other use of
#: HMAC-SHA512. Defined by the SLIP, do not change it.
SEED_KEY = b"ed25519 seed"

#: Length of both halves of a SLIP-0010 node: private key and chain code.
NODE_BYTES = 32

_PATH_RE = re.compile(r"^[0-9]+'?$")


class Slip10Error(ValueError):
    """Raised for any malformed input. Never return a partial/empty value."""


# ---------------------------------------------------------------------------
# Master key
# ---------------------------------------------------------------------------

def master_from_seed(seed: bytes) -> tuple[bytes, bytes]:
    """``seed`` -> ``(private_key, chain_code)`` for the master node.

    ``I = HMAC-SHA512(key="ed25519 seed", data=seed)``; the left half is the
    private key, the right half is the chain code.
    """
    if not isinstance(seed, bytes):
        raise Slip10Error(f"seed must be bytes, got {type(seed).__name__}")
    if not seed:
        raise Slip10Error("seed must not be empty")
    i = hmac.new(SEED_KEY, seed, hashlib.sha512).digest()
    return i[:NODE_BYTES], i[NODE_BYTES:]


# ---------------------------------------------------------------------------
# Child derivation
# ---------------------------------------------------------------------------

def ckd_priv(priv: bytes, chain: bytes, index: int) -> tuple[bytes, bytes]:
    """Derive one hardened child: ``(priv, chain, index) -> (priv', chain')``.

    ``index`` must have the hardened bit set. A non-hardened index raises
    instead of silently producing a value that no ed25519 wallet can reproduce.
    """
    if not isinstance(priv, bytes) or len(priv) != NODE_BYTES:
        raise Slip10Error(f"private key must be {NODE_BYTES} bytes")
    if not isinstance(chain, bytes) or len(chain) != NODE_BYTES:
        raise Slip10Error(f"chain code must be {NODE_BYTES} bytes")
    if not isinstance(index, int) or isinstance(index, bool):
        raise Slip10Error(f"index must be an int, got {type(index).__name__}")
    if not 0 <= index <= MAX_INDEX:
        raise Slip10Error(f"index must be in 0..{MAX_INDEX}, got {index}")
    if not index & HARDENED_BIT:
        raise Slip10Error(
            f"index {index} is not hardened -- ed25519 supports hardened "
            f"derivation only (SLIP-0010). Use {index | HARDENED_BIT} "
            f"(i.e. {index}' )."
        )
    data = b"\x00" + priv + index.to_bytes(4, "big")
    i = hmac.new(chain, data, hashlib.sha512).digest()
    return i[:NODE_BYTES], i[NODE_BYTES:]


# ---------------------------------------------------------------------------
# Paths
# ---------------------------------------------------------------------------

def parse_path(path: str) -> list[int]:
    """``"m/44'/3888'/0'"`` -> ``[44', 3888', 0']`` as raw 32-bit ints.

    Only the apostrophe form is accepted. ``h``/``H`` are common in other
    libraries but are not what the SLIP uses, and accepting two spellings of
    the same path is how a wallet ends up with two different keys for one
    account.
    """
    if not isinstance(path, str):
        raise Slip10Error(f"path must be a string, got {type(path).__name__}")
    text = path.strip()
    if text == "m":
        return []
    if not text.startswith("m/"):
        raise Slip10Error(f"path must start with 'm' or 'm/', got {path!r}")

    parts = text[2:].split("/")
    if any(not part for part in parts):
        raise Slip10Error(f"path has an empty component: {path!r}")

    out: list[int] = []
    for part in parts:
        if not _PATH_RE.match(part):
            raise Slip10Error(
                f"path component {part!r} is malformed -- expected digits with "
                f"an optional trailing apostrophe, e.g. 3888'"
            )
        hardened = part.endswith("'")
        digits = part[:-1] if hardened else part
        value = int(digits)
        if value > MAX_INDEX:
            raise Slip10Error(
                f"path component {part!r} exceeds {MAX_INDEX}"
            )
        out.append(value | HARDENED_BIT if hardened else value)
    return out


def derive_path(seed: bytes, path: str) -> tuple[bytes, bytes]:
    """``(seed, path)`` -> ``(private_key, chain_code)`` at that node."""
    priv, chain = master_from_seed(seed)
    for index in parse_path(path):
        priv, chain = ckd_priv(priv, chain, index)
    return priv, chain


# ---------------------------------------------------------------------------
# Public key
# ---------------------------------------------------------------------------

def pubkey_from_priv(priv: bytes) -> bytes:
    """32-byte ed25519 private key -> 32-byte public key."""
    if not isinstance(priv, bytes) or len(priv) != NODE_BYTES:
        raise Slip10Error(f"private key must be {NODE_BYTES} bytes")
    try:
        import nacl.signing
    except ImportError as exc:  # pragma: no cover - environment dependent
        raise Slip10Error(
            "deriving the public key needs PyNaCl (pip install pynacl)"
        ) from exc
    return nacl.signing.SigningKey(priv).verify_key.encode()


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def _main(argv: list[str]) -> int:
    usage = (
        "usage:\n"
        "  python slip10.py derive <seed-hex> <path>\n"
        "  python slip10.py pub <privkey-hex>\n"
        "  python slip10.py selftest"
    )
    if len(argv) < 2:
        print(usage)
        return 2
    cmd = argv[1]

    if cmd == "derive":
        if len(argv) < 4:
            print(usage); return 2
        try:
            seed = bytes.fromhex(argv[2])
        except ValueError as exc:
            print(f"seed is not valid hex: {exc}")
            return 2
        try:
            priv, chain = derive_path(seed, argv[3])
            pub = pubkey_from_priv(priv).hex()
        except Slip10Error as exc:
            print(f"error: {exc}")
            return 1
        print(f"path      {argv[3]}")
        print(f"private   {priv.hex()}")
        print(f"chain     {chain.hex()}")
        print(f"public    {pub}")
        return 0

    if cmd == "pub":
        if len(argv) < 3:
            print(usage); return 2
        try:
            priv = bytes.fromhex(argv[2])
        except ValueError as exc:
            print(f"private key is not valid hex: {exc}")
            return 2
        try:
            print(pubkey_from_priv(priv).hex())
        except Slip10Error as exc:
            print(f"error: {exc}")
            return 1
        return 0

    if cmd == "selftest":
        import test_slip10
        return test_slip10.run()

    print(usage)
    return 2


if __name__ == "__main__":
    raise SystemExit(_main(__import__("sys").argv))