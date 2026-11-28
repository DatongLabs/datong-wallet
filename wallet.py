"""Datong wallet -- master seed and account derivation for coin type 3888.

Scope
-----
This module owns exactly three things:

  1. the master seed file (create once, never overwrite),
  2. the account derivation path ``m/44'/3888'/x'``,
  3. the display address, which is produced by the chain's own ``keyfmt``.

It does **not** touch the chain, the keystore in ``mvp/codes/keys/`` or any
validator identity. Those are separate concerns with separate lifetimes.

Why the address encoding is imported and not copied
---------------------------------------------------
``keyfmt.py`` is the single definition of a Datong Key. Copying it here would
create a second implementation that drifts the first time either side changes.
The import is read-only: nothing in ``mvp/`` is modified, and this module never
writes there.

Seed file
---------
Default ``<repo>/secrets/datong-wallet.seed``, 32 lowercase hex chars plus a
newline -- the same shape as the validator keys, so the same backup runbook
applies. Override with ``DATONG_WALLET_SEED`` (used by the tests).

The seed is 128 bits, which is the entropy of a 12-word BIP-39 phrase. The
phrase is a 1:1 backup of the seed, not a KDF input.

The seed is the wallet. There is no password reset: losing the file means
losing every account derived from it, and a passphrase is deliberately not
implemented, because a passphrase that is forgotten is indistinguishable from
a lost seed.
"""

from __future__ import annotations

import os
import stat
import sys

import slip10

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

#: SLIP-0044 coin type registered for Datong Point.
COIN_TYPE = 3888

#: BIP-44 purpose. Hardened, as everything on ed25519 must be.
PURPOSE = 44

#: Path template. ``x`` is the account index.
ACCOUNT_PATH = "m/44'/{coin}'/{index}'"

#: The chain's key encoding lives here. Read-only.
_MVP_CODES = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "mvp", "codes"
)

# Make the chain code importable without copying it. Idempotent, and touches
# nothing inside mvp/ -- the directory is only added to sys.path.
if os.path.isdir(_MVP_CODES) and _MVP_CODES not in sys.path:
    sys.path.insert(0, _MVP_CODES)

SEED_BYTES = 16
SEED_HEX_LEN = 32
SEED_WORDS = 12

#: No passphrase, no change level, no address level -- see module docstring.
MAX_ACCOUNT = slip10.MAX_INDEX


class WalletError(RuntimeError):
    """Raised for any wallet-level failure. Never return a partial value."""


# ---------------------------------------------------------------------------
# keyfmt (read-only import from the chain code)
# ---------------------------------------------------------------------------

_keyfmt = None


def _keyfmt_module():
    """Import ``keyfmt`` from ``mvp/codes`` without modifying anything there."""
    global _keyfmt
    if _keyfmt is not None:
        return _keyfmt
    try:
        import keyfmt as mod
    except ImportError as exc:
        raise WalletError(
            f"cannot import keyfmt from {_MVP_CODES}: {exc}\n"
            f"  -- the address encoding lives with the chain code; this wallet "
            f"only reads it."
        ) from exc
    _keyfmt = mod
    return _keyfmt


# ---------------------------------------------------------------------------
# Seed file
# ---------------------------------------------------------------------------

def seed_path() -> str:
    override = os.environ.get("DATONG_WALLET_SEED")
    if override:
        return override
    repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    return os.path.join(repo_root, "secrets", "datong-wallet.seed")


def _restrict(path: str) -> None:
    """Best-effort 600. Windows cannot enforce this, so it stays a warning."""
    try:
        os.chmod(path, stat.S_IRUSR | stat.S_IWUSR)
    except OSError:
        pass


def create_master(force: bool = False) -> str:
    """Create a fresh master seed and return its path.

    Refuses to overwrite: a new seed is a new wallet, and silently replacing
    one would orphan every account already derived from the old one.
    """
    path = seed_path()
    if os.path.exists(path) and not force:
        raise WalletError(
            f"master seed already exists: {path}\n"
            f"  -- refusing to overwrite. Delete it manually if you really mean "
            f"to start a new wallet."
        )
    seed = os.urandom(SEED_BYTES)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        f.write(seed.hex() + "\n")
    _restrict(path)
    return path


def load_master() -> bytes:
    """Read the master seed. Raises WalletError with an actionable message."""
    path = seed_path()
    if not os.path.exists(path):
        raise WalletError(
            f"missing master seed: {path}\n"
            f"  -> run: python wallet.py init"
        )
    with open(path, "r", encoding="utf-8") as f:
        text = f.read().strip()
    if not text:
        raise WalletError(f"master seed file is empty: {path}")
    try:
        seed = bytes.fromhex(text)
    except ValueError as exc:
        raise WalletError(f"master seed is not valid hex: {path} ({exc})") from exc
    if len(seed) != SEED_BYTES:
        raise WalletError(
            f"master seed must be {SEED_BYTES} bytes ({SEED_HEX_LEN} hex), "
            f"got {len(seed)}: {path}"
        )
    return seed


def _mnemonic_lib():
    """Import the BIP-39 reference implementation lazily.

    Not ``keyfmt``: its mnemonic helpers are pinned to a 32-byte seed, and this
    wallet's master seed is 16 bytes. Encoding and decoding both live here so
    the two directions cannot drift apart.
    """
    try:
        from mnemonic import Mnemonic
    except ImportError as exc:  # pragma: no cover - environment dependent
        raise WalletError(
            "mnemonic support needs the 'mnemonic' package (pip install mnemonic)"
        ) from exc
    return Mnemonic("english")


def mnemonic() -> str:
    """The master seed as a 12-word BIP-39 phrase, for offline backup."""
    seed = load_master()
    try:
        return _mnemonic_lib().to_mnemonic(seed)
    except Exception as exc:  # noqa: BLE001 - normalise the library's errors
        raise WalletError(f"cannot encode the master seed: {exc}") from exc


def seed_from_words(words: str) -> bytes:
    """12-word phrase -> 16-byte master seed. Raises WalletError."""
    text = " ".join(words.split())
    if not text:
        raise WalletError("the phrase is empty")
    try:
        seed = _mnemonic_lib().to_entropy(text)
    except Exception as exc:  # noqa: BLE001 - normalise the library's errors
        raise WalletError(f"not a valid BIP-39 phrase: {exc}") from exc
    if len(seed) != SEED_BYTES:
        raise WalletError(
            f"the phrase must encode {SEED_BYTES} bytes ({SEED_WORDS} words), "
            f"got {len(seed)} bytes"
        )
    return seed


def restore(words: str, force: bool = False) -> str:
    """Recreate the master seed from a 12-word phrase. Returns the file path.

    Refuses to overwrite for the same reason ``create_master`` does: writing a
    seed over an existing one silently orphans every account derived from it.
    """
    path = seed_path()
    if os.path.exists(path) and not force:
        raise WalletError(
            f"master seed already exists: {path}\n"
            f"  -- refusing to overwrite. Delete it manually if you really mean "
            f"to replace this wallet."
        )
    seed = seed_from_words(words)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        f.write(seed.hex() + "\n")
    _restrict(path)
    return path


# ---------------------------------------------------------------------------
# Derivation
# ---------------------------------------------------------------------------

def account_path(index: int) -> str:
    if not isinstance(index, int) or isinstance(index, bool):
        raise WalletError(f"account index must be an int, got {type(index).__name__}")
    if not 0 <= index <= MAX_ACCOUNT:
        raise WalletError(f"account index must be in 0..{MAX_ACCOUNT}, got {index}")
    return ACCOUNT_PATH.format(coin=COIN_TYPE, index=index)


def derive(index: int, seed: bytes | None = None) -> dict[str, str]:
    """Derive one account.

    Returns ``{"index", "path", "seed", "pubkey", "datong"}`` where ``seed`` is
    the account's private key and ``datong`` is the 56-char display address.
    """
    path = account_path(index)
    if seed is None:
        seed = load_master()
    priv, _ = slip10.derive_path(seed, path)
    pub_hex = slip10.pubkey_from_priv(priv).hex()
    keyfmt = _keyfmt_module()
    return {
        "index": str(index),
        "path": path,
        "seed": priv.hex(),
        "pubkey": pub_hex,
        "datong": keyfmt.pubkey_to_datong(pub_hex),
    }


def address(index: int, seed: bytes | None = None) -> str:
    """Just the display address for one account."""
    return derive(index, seed)["datong"]


def check() -> tuple[bool, list[str]]:
    """Integrity self-check. Prints nothing, returns (ok, messages)."""
    msgs: list[str] = []
    try:
        seed = load_master()
    except WalletError as exc:
        return False, [str(exc)]
    msgs.append(f"[ok] master seed readable ({len(seed)} bytes)")
    try:
        a = derive(0, seed)
        b = derive(0, seed)
    except WalletError as exc:
        return False, msgs + [f"[fail] derivation: {exc}"]
    if a != b:
        return False, msgs + ["[fail] derivation is not deterministic"]
    msgs.append(f"[ok] m/44'/{COIN_TYPE}'/0' deterministic")
    if len(a["datong"]) != 56:
        return False, msgs + [f"[fail] address is {len(a['datong'])} chars, expected 56"]
    msgs.append("[ok] address is 56 chars")
    if seed_from_words(mnemonic()) != seed:
        return False, msgs + ["[fail] the phrase does not round-trip to the master seed"]
    msgs.append(f"[ok] {SEED_WORDS}-word phrase round-trips to the master seed")
    return True, msgs


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def _main(argv: list[str]) -> int:
    usage = (
        "usage:\n"
        "  python wallet.py init                    # create the master seed (once)\n"
        "  python wallet.py restore \"w1 w2 ... w12\" # recreate from the phrase\n"
        "  python wallet.py show <index>            # address + path for one account\n"
        "  python wallet.py list [n]                # first n accounts (default 5)\n"
        "  python wallet.py mnemonic                # 12-word backup phrase\n"
        "  python wallet.py check                   # integrity self-check"
    )
    if len(argv) < 2:
        print(usage)
        return 2
    cmd = argv[1]

    try:
        if cmd == "init":
            path = create_master()
            print(f"master seed written to {path}")
            print(f"chmod 600 where the platform supports it; back it up offline.")
            print()
            print(f"mnemonic  {mnemonic()}")
            print()
            print("Write the phrase down. It is the wallet: there is no reset.")
            return 0

        if cmd == "restore":
            if len(argv) < 3:
                print(usage); return 2
            path = restore(argv[2])
            print(f"master seed restored to {path}")
            print(f"derived account 0: {address(0)}")
            return 0

        if cmd == "show":
            if len(argv) < 3:
                print(usage); return 2
            acct = derive(int(argv[2]))
            print(f"path      {acct['path']}")
            print(f"datong    {acct['datong']}")
            print(f"pubkey    {acct['pubkey']}")
            return 0

        if cmd == "list":
            n = int(argv[2]) if len(argv) > 2 else 5
            for i in range(n):
                acct = derive(i)
                print(f"{i:3d}  {acct['datong']}")
            return 0

        if cmd == "mnemonic":
            print(mnemonic())
            return 0

        if cmd == "check":
            ok, msgs = check()
            for m in msgs:
                print(m)
            print("\nresult: " + ("ok" if ok else "failed"))
            return 0 if ok else 1
    except slip10.Slip10Error as exc:
        print(f"error: {exc}")
        return 1
    except WalletError as exc:
        print(f"error: {exc}")
        return 1
    except ValueError as exc:
        print(f"error: {exc}")
        return 2

    print(usage)
    return 2


if __name__ == "__main__":
    raise SystemExit(_main(sys.argv))