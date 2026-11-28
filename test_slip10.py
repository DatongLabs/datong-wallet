"""Test vectors for slip10.py.

Two independent sources, and the second one is the one that matters:

1. **SLIP-0010 official ed25519 vectors** (vectors 1 and 2). These pin the
   primitive: master key, chain code and the hardened child chain.
2. **SEP-0005 test 1** -- Stellar's published mnemonic, seed and ten
   ``m/44'/148'/x'`` addresses. Running our code with coin type 148 must
   reproduce all ten addresses and all ten secret seeds exactly. Only once
   that passes does running the same code with 3888 mean anything.

Run: ``python test_slip10.py`` or ``python slip10.py selftest``.
"""

from __future__ import annotations

import base64
import struct
import sys

import slip10

# ---------------------------------------------------------------------------
# 1. SLIP-0010, test vector 1 for ed25519
# ---------------------------------------------------------------------------

SEED_V1 = "000102030405060708090a0b0c0d0e0f"

# (path, chain code, private key, public key as 33 bytes with the 0x00 prefix)
VECTOR_1 = [
    (
        "m",
        "90046a93de5380a72b5e45010748567d5ea02bbf6522f979e05c0d8d8ca9fffb",
        "2b4be7f19ee27bbf30c667b642d5f4aa69fd169872f8fc3059c08ebae2eb19e7",
        "00a4b2856bfec510abab89753fac1ac0e1112364e7d250545963f135f2a33188ed",
    ),
    (
        "m/0'",
        "8b59aa11380b624e81507a27fedda59fea6d0b779a778918a2fd3590e16e9c69",
        "68e0fe46dfb67e368c75379acec591dad19df3cde26e63b93a8e704f1dade7a3",
        "008c8a13df77a28f3445213a0f432fde644acaa215fc72dcdf300d5efaa85d350c",
    ),
    (
        "m/0'/1'",
        "a320425f77d1b5c2505a6b1b27382b37368ee640e3557c315416801243552f14",
        "b1d0bad404bf35da785a64ca1ac54b2617211d2777696fbffaf208f746ae84f2",
        "001932a5270f335bed617d5b935c80aedb1a35bd9fc1e31acafd5372c30f5c1187",
    ),
    (
        "m/0'/1'/2'",
        "2e69929e00b5ab250f49c3fb1c12f252de4fed2c1db88387094a0f8c4c9ccd6c",
        "92a5b23c0b8a99e37d07df3fb9966917f5d06e02ddbd909c7e184371463e9fc9",
        "00ae98736566d30ed0e9d2f4486a64bc95740d89c7db33f52121f8ea8f76ff0fc1",
    ),
    (
        "m/0'/1'/2'/2'",
        "8f6d87f93d750e0efccda017d662a1b31a266e4a6f5993b15f5c1f07f74dd5cc",
        "30d1dc7e5fc04c31219ab25a27ae00b50f6fd66622f6e9c913253d6511d1e662",
        "008abae2d66361c879b900d204ad2cc4984fa2aa344dd7ddc46007329ac76c429c",
    ),
    (
        "m/0'/1'/2'/2'/1000000000'",
        "68789923a0cac2cd5a29172a475fe9e0fb14cd6adb5ad98a3fa70333e7afa230",
        "8f94d394a8e8fd6b1bc2f3f49f5c47e385281d5c17e65324b0f62483e37e8793",
        "003c24da049451555d51a7014a37337aa4e12d41e485abccfa46b47dfb2af54b7a",
    ),
]

# ---------------------------------------------------------------------------
# 2. SLIP-0010, test vector 2 for ed25519
# ---------------------------------------------------------------------------

SEED_V2 = (
    "fffcf9f6f3f0edeae7e4e1dedbd8d5d2cfccc9c6c3c0bdbab7b4b1aeaba8a5a29f"
    "9c999693908d8a8784817e7b7875726f6c696663605d5a5754514e4b484542"
)

VECTOR_2 = [
    (
        "m",
        "ef70a74db9c3a5af931b5fe73ed8e1a53464133654fd55e7a66f8570b8e33c3b",
        "171cb88b1b3c1db25add599712e36245d75bc65a1a5c9e18d76f9f2b1eab4012",
        "008fe9693f8fa62a4305a140b9764c5ee01e455963744fe18204b4fb948249308a",
    ),
    (
        "m/0'",
        "0b78a3226f915c082bf118f83618a618ab6dec793752624cbeb622acb562862d",
        "1559eb2bbec5790b0c65d8693e4d0875b1747f4970ae8b650486ed7470845635",
        "0086fab68dcb57aa196c77c5f264f215a112c22a912c10d123b0d03c3c28ef1037",
    ),
    (
        "m/0'/2147483647'",
        "138f0b2551bcafeca6ff2aa88ba8ed0ed8de070841f0c4ef0165df8181eaad7f",
        "ea4f5bfe8694d8bb74b7b59404632fd5968b774ed545e810de9c32a4fb4192f4",
        "005ba3b9ac6e90e83effcd25ac4e58a1365a9e35a3d3ae5eb07b9e4d90bcf7506d",
    ),
    (
        "m/0'/2147483647'/1'",
        "73bd9fff1cfbde33a1b846c27085f711c0fe2d66fd32e139d3ebc28e5a4a6b90",
        "3757c7577170179c7868353ada796c839135b3d30554bbb74a4b1e4a5a58505c",
        "002e66aa57069c86cc18249aecf5cb5a9cebbfd6fadeab056254763874a9352b45",
    ),
    (
        "m/0'/2147483647'/1'/2147483646'",
        "0902fe8a29f9140480a00ef244bd183e8a13288e4412d8389d140aac1794825a",
        "5837736c89570de861ebc173b1086da4f505d4adb387c6a1b1342d5e4ac9ec72",
        "00e33c0f7d81d843c572275f287498e8d408654fdf0d1e065b84e2e6f157aab09b",
    ),
]

# ---------------------------------------------------------------------------
# 3. SEP-0005 test 1 -- Stellar, coin type 148
# ---------------------------------------------------------------------------

SEP5_SEED = (
    "e4a5a632e70943ae7f07659df1332160937fad82587216a4c64315a0fb39497ee"
    "4a01f76ddab4cba68147977f3a147b6ad584c41808e8238a07f6cc4b582f186"
)

# m/44'/148' private key, published in SEP-0005.
SEP5_ACCOUNT_KEY = "e0eec84fe165cd427cb7bc9b6cfdef0555aa1cb6f9043ff1fe986c3c8ddd22e3"

# (index, account address, secret seed)
SEP5_ACCOUNTS = [
    ("GDRXE2BQUC3AZNPVFSCEZ76NJ3WWL25FYFK6RGZGIEKWE4SOOHSUJUJ6",
     "SBGWSG6BTNCKCOB3DIFBGCVMUPQFYPA2G4O34RMTB343OYPXU5DJDVMN"),
    ("GBAW5XGWORWVFE2XTJYDTLDHXTY2Q2MO73HYCGB3XMFMQ562Q2W2GJQX",
     "SCEPFFWGAG5P2VX5DHIYK3XEMZYLTYWIPWYEKXFHSK25RVMIUNJ7CTIS"),
    ("GAY5PRAHJ2HIYBYCLZXTHID6SPVELOOYH2LBPH3LD4RUMXUW3DOYTLXW",
     "SDAILLEZCSA67DUEP3XUPZJ7NYG7KGVRM46XA7K5QWWUIGADUZCZWTJP"),
    ("GAOD5NRAEORFE34G5D4EOSKIJB6V4Z2FGPBCJNQI6MNICVITE6CSYIAE",
     "SBMWLNV75BPI2VB4G27RWOMABVRTSSF7352CCYGVELZDSHCXWCYFKXIX"),
    ("GBCUXLFLSL2JE3NWLHAWXQZN6SQC6577YMAU3M3BEMWKYPFWXBSRCWV4",
     "SCPCY3CEHMOP2TADSV2ERNNZBNHBGP4V32VGOORIEV6QJLXD5NMCJUXI"),
    ("GBRQY5JFN5UBG5PGOSUOL4M6D7VRMAYU6WW2ZWXBMCKB7GPT3YCBU2XZ",
     "SCK27SFHI3WUDOEMJREV7ZJQG34SCBR6YWCE6OLEXUS2VVYTSNGCRS6X"),
    ("GBY27SJVFEWR3DUACNBSMJB6T4ZPR4C7ZXSTHT6GMZUDL23LAM5S2PQX",
     "SDJ4WDPOQAJYR3YIAJOJP3E6E4BMRB7VZ4QAEGCP7EYVDW6NQD3LRJMZ"),
    ("GAY7T23Z34DWLSTEAUKVBPHHBUE4E3EMZBAQSLV6ZHS764U3TKUSNJOF",
     "SA3HXJUCE2N27TBIZ5JRBLEBF3TLPQEBINP47E6BTMIWW2RJ5UKR2B3L"),
    ("GDJTCF62UUYSAFAVIXHPRBR4AUZV6NYJR75INVDXLLRZLZQ62S44443R",
     "SCD5OSHUUC75MSJG44BAT3HFZL2HZMMQ5M4GPDL7KA6HJHV3FLMUJAME"),
    ("GBTVYYDIYWGUQUTKX6ZMLGSZGMTESJYJKJWAATGZGITA25ZB6T5REF44",
     "SCJGVMJ66WAUHQHNLMWDFGY2E72QKSI3XGSBYV6BANDFUFE7VY4XNXXR"),
]

# StrKey version bytes: (6 << 3) for the public account id, (18 << 3) for the seed.
STRKEY_ACCOUNT_ID = 6 << 3
STRKEY_SEED = 18 << 3


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _crc16_x25(data: bytes) -> int:
    """CRC-16/CCITT-FALSE (poly 0x1021, init 0, non-reflected, no xorout).

    Despite the name used in older notes, this is *not* X-25: the input is not
    reflected and there is no final xor. It is the checksum Stellar StrKey uses.
    """
    crc = 0x0000
    for byte in data:
        crc ^= byte << 8
        for _ in range(8):
            crc = ((crc << 1) ^ 0x1021) & 0xFFFF if crc & 0x8000 else (crc << 1) & 0xFFFF
    return crc


def strkey(version: int, payload: bytes) -> str:
    """Stellar StrKey, test-only. Needed to compare against SEP-0005 vectors."""
    body = bytes([version]) + payload
    raw = body + struct.pack("<H", _crc16_x25(body))
    return base64.b32encode(raw).decode("ascii").rstrip("=")


class Checker:
    def __init__(self) -> None:
        self.passed = 0
        self.failed: list[str] = []

    def check(self, label: str, got, want) -> None:
        if got == want:
            self.passed += 1
        else:
            self.failed.append(f"{label}\n    got  {got}\n    want {want}")

    def raises(self, label: str, fn) -> None:
        try:
            fn()
        except slip10.Slip10Error:
            self.passed += 1
        except Exception as exc:  # noqa: BLE001 - wrong exception is a failure
            self.failed.append(f"{label}\n    raised {type(exc).__name__}: {exc}")
        else:
            self.failed.append(f"{label}\n    did not raise")


# ---------------------------------------------------------------------------
# Test groups
# ---------------------------------------------------------------------------

def _run_slip10_vectors(c: Checker, seed_hex: str, vectors, tag: str) -> None:
    seed = bytes.fromhex(seed_hex)
    for path, chain_want, priv_want, pub_want in vectors:
        priv, chain = slip10.derive_path(seed, path)
        c.check(f"{tag} {path} chain", chain.hex(), chain_want)
        c.check(f"{tag} {path} private", priv.hex(), priv_want)
        # SLIP-0010 serializes an ed25519 public key as 0x00 || 32 bytes.
        c.check(f"{tag} {path} public", "00" + slip10.pubkey_from_priv(priv).hex(), pub_want)


def _run_sep5(c: Checker) -> None:
    seed = bytes.fromhex(SEP5_SEED)
    priv, _ = slip10.derive_path(seed, "m/44'/148'")
    c.check("SEP-0005 m/44'/148' private", priv.hex(), SEP5_ACCOUNT_KEY)

    for index, (addr_want, seed_want) in enumerate(SEP5_ACCOUNTS):
        path = f"m/44'/148'/{index}'"
        priv, _ = slip10.derive_path(seed, path)
        pub = slip10.pubkey_from_priv(priv)
        c.check(f"SEP-0005 {path} address", strkey(STRKEY_ACCOUNT_ID, pub), addr_want)
        c.check(f"SEP-0005 {path} seed", strkey(STRKEY_SEED, priv), seed_want)


def _run_negative(c: Checker) -> None:
    # Non-hardened derivation does not exist on ed25519.
    c.raises(
        "non-hardened index is rejected",
        lambda: slip10.ckd_priv(b"\x01" * 32, b"\x02" * 32, 0),
    )
    # A BIP-44 style path with non-hardened levels must fail loudly.
    c.raises(
        "m/44'/3888'/0'/0/0 is rejected",
        lambda: slip10.derive_path(bytes.fromhex(SEED_V1), "m/44'/3888'/0'/0/0"),
    )
    # Two spellings of one path is how wallets end up with two keys.
    c.raises("h/H spelling is rejected", lambda: slip10.parse_path("m/44h/3888h"))
    c.raises("missing m is rejected", lambda: slip10.parse_path("44'/3888'"))
    c.raises("empty component is rejected", lambda: slip10.parse_path("m/44'//0'"))
    c.raises("empty seed is rejected", lambda: slip10.master_from_seed(b""))
    c.raises(
        "index above 2^32-1 is rejected",
        lambda: slip10.parse_path("m/4294967296'"),
    )
    # The hardened bit itself is a valid index, not an overflow.
    c.check("m/0' parses", slip10.parse_path("m/0'"), [0 | slip10.HARDENED_BIT])
    c.check("m parses to the empty path", slip10.parse_path("m"), [])


def _run_datong(c: Checker) -> None:
    """The path we will actually register. No address encoding here on purpose:
    that lives with the chain code, and this module must not import it."""
    seed = bytes.fromhex(SEED_V1)
    priv_a, _ = slip10.derive_path(seed, "m/44'/3888'/0'")
    priv_b, _ = slip10.derive_path(seed, "m/44'/3888'/0'")
    c.check("m/44'/3888'/0' is deterministic", priv_a, priv_b)
    c.check("m/44'/3888'/0' is 32 bytes", len(priv_a), 32)
    c.check("m/44'/3888'/0' public is 32 bytes", len(slip10.pubkey_from_priv(priv_a)), 32)
    # Account 1 must differ from account 0.
    priv_1, _ = slip10.derive_path(seed, "m/44'/3888'/1'")
    c.check("account 1 differs from account 0", priv_1 != priv_a, True)


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def run() -> int:
    c = Checker()
    _run_slip10_vectors(c, SEED_V1, VECTOR_1, "SLIP-0010 v1")
    _run_slip10_vectors(c, SEED_V2, VECTOR_2, "SLIP-0010 v2")
    _run_sep5(c)
    _run_negative(c)
    _run_datong(c)

    print(f"passed {c.passed}, failed {len(c.failed)}")
    for line in c.failed:
        print(f"FAIL {line}")
    if not c.failed:
        print("SLIP-0010 + SEP-0005 vectors reproduced exactly.")
    return 1 if c.failed else 0


if __name__ == "__main__":
    sys.exit(run())