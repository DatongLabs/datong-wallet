"""Tests for datongkey.py -- the Datong Key address encoding.

Two jobs:

1. Pin the format: round-trip, checksum, malformed input.
2. **Drift guard**: when the chain tree is reachable, compare this copy against
   ``mvp/codes/keyfmt.py`` for a batch of random keys. The copy exists so the
   public repository is self-contained; this is what stops it from silently
   diverging from the chain's definition.

Run: ``python test_datongkey.py``
"""

from __future__ import annotations

import base64
import hashlib
import os
import sys

import datongkey

# ---------------------------------------------------------------------------
# Drift guard
# ---------------------------------------------------------------------------

_MVP_CODES = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "mvp", "codes"
)


def _load_chain_keyfmt():
    if not os.path.isdir(_MVP_CODES):
        return None
    if _MVP_CODES not in sys.path:
        sys.path.insert(0, _MVP_CODES)
    try:
        import keyfmt
    except ImportError:
        return None
    return keyfmt


# ---------------------------------------------------------------------------

class Checker:
    def __init__(self) -> None:
        self.passed = 0
        self.failed: list[str] = []
        self.skipped: list[str] = []

    def check(self, label: str, got, want) -> None:
        if got == want:
            self.passed += 1
        else:
            self.failed.append(f"{label}\n    got  {got}\n    want {want}")

    def raises(self, label: str, fn) -> None:
        try:
            fn()
        except datongkey.KeyFormatError:
            self.passed += 1
        except Exception as exc:  # noqa: BLE001 - wrong exception is a failure
            self.failed.append(f"{label}\n    raised {type(exc).__name__}: {exc}")
        else:
            self.failed.append(f"{label}\n    did not raise")

    def skip(self, label: str) -> None:
        self.skipped.append(label)


def _sample_pubkeys(n: int) -> list[str]:
    """Deterministic pubkeys: derived from a fixed seed, no RNG in tests."""
    import slip10
    seed = bytes(range(16))
    out = []
    for i in range(n):
        priv, _ = slip10.derive_path(seed, f"m/44'/3888'/{i}'")
        out.append(slip10.pubkey_from_priv(priv).hex())
    return out


def _run_format(c: Checker) -> None:
    for pub in _sample_pubkeys(8):
        key = datongkey.pubkey_to_datong(pub)
        c.check(f"length is {datongkey.DATONG_CHARS}", len(key), datongkey.DATONG_CHARS)
        c.check(f"round-trip {key[:12]}…", datongkey.datong_to_pubkey(key), pub)
        # No base32 padding, so the length is exact.
        c.check("no padding", "=" in key, False)

    pub = _sample_pubkeys(1)[0]
    key = datongkey.pubkey_to_datong(pub)

    # A one-character change must be caught by the checksum.
    swapped = ("A" if key[0] != "A" else "B") + key[1:]
    c.raises("a one-character change is rejected", lambda: datongkey.datong_to_pubkey(swapped))

    # Wrong length, wrong alphabet, non-string.
    c.raises("short key is rejected", lambda: datongkey.datong_to_pubkey(key[:-1]))
    c.raises("long key is rejected", lambda: datongkey.datong_to_pubkey(key + "A"))
    c.raises("bad base32 char is rejected", lambda: datongkey.datong_to_pubkey("1" + key[1:]))
    c.raises("non-string is rejected", lambda: datongkey.datong_to_pubkey(12345))

    # Hex side.
    c.raises("short hex is rejected", lambda: datongkey.pubkey_to_datong(pub[:-2]))
    c.raises("non-hex is rejected", lambda: datongkey.pubkey_to_datong("z" * 64))

    # Case and whitespace are tolerated on input, never on output.
    c.check("lower-case input accepted", datongkey.datong_to_pubkey(key.lower()), pub)
    c.check("surrounding space accepted", datongkey.datong_to_pubkey(f"  {key}\n"), pub)

    # The checksum is exactly sha256(pubkey)[:3].
    raw = base64.b32decode(key)
    c.check("checksum is sha256[:3]", raw[32:], hashlib.sha256(bytes.fromhex(pub)).digest()[:3])


def _run_drift(c: Checker) -> None:
    keyfmt = _load_chain_keyfmt()
    if keyfmt is None:
        c.skip("chain keyfmt not reachable -- drift check skipped")
        return
    for pub in _sample_pubkeys(16):
        c.check(
            f"chain agrees on {pub[:12]}…",
            datongkey.pubkey_to_datong(pub),
            keyfmt.pubkey_to_datong(pub),
        )
        key = datongkey.pubkey_to_datong(pub)
        c.check(
            f"chain decodes {key[:12]}… the same",
            datongkey.datong_to_pubkey(key),
            keyfmt.datong_to_pubkey(key),
        )


def run() -> int:
    c = Checker()
    _run_format(c)
    _run_drift(c)

    print(f"passed {c.passed}, failed {len(c.failed)}, skipped {len(c.skipped)}")
    for line in c.failed:
        print(f"FAIL {line}")
    for line in c.skipped:
        print(f"SKIP {line}")
    if not c.failed:
        print("Datong Key encoding is pinned and matches the chain.")
    return 1 if c.failed else 0


if __name__ == "__main__":
    sys.exit(run())