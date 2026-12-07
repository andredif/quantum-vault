#!/usr/bin/env python3
"""Independent reference implementation of Quantum Vault key derivation.

Uses only the Python standard library (hashlib), so it shares no code with the
Rust crate. It prints the 32-byte key-generation seed (ML-DSA xi) for a
mnemonic, passphrase, path and algorithm. The Rust regression test
`mnemonic_derivation_regression_vector` must agree with it.

    python3 tools/derive_reference.py \
        "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about" \
        "" "//quantum-vault//account//0" 0x01
"""

import hashlib
import struct
import sys
import unicodedata


def kdf(label: bytes, parts: list[bytes]) -> bytes:
    """SHAKE256 over length-prefixed (u32 LE) label and parts, 32-byte output."""
    h = hashlib.shake_256()
    for x in [label, *parts]:
        h.update(struct.pack("<I", len(x)) + x)
    return h.digest(32)


def bip39_seed(mnemonic: str, passphrase: str) -> bytes:
    # The checksum is NOT validated here; the Rust side does that.
    m = unicodedata.normalize("NFKD", mnemonic).encode()
    salt = unicodedata.normalize("NFKD", "mnemonic" + passphrase).encode()
    return hashlib.pbkdf2_hmac("sha512", m, salt, 2048)


def keygen_seed(mnemonic: str, passphrase: str, path: str, alg_id: int) -> bytes:
    node = kdf(b"quantum-vault/v1/kdf/root-from-bip39", [bip39_seed(mnemonic, passphrase)])
    if path:
        assert path.startswith("//"), "only hard junctions are supported"
        for junction in path[2:].split("//"):
            assert junction and "/" not in junction, f"bad junction {junction!r}"
            node = kdf(b"quantum-vault/v1/kdf/hard-junction", [node, junction.encode()])
    return kdf(b"quantum-vault/v1/kdf/keygen-seed", [bytes([alg_id]), node])


if __name__ == "__main__":
    if len(sys.argv) != 5:
        sys.exit(__doc__)
    mnemonic, passphrase, path, alg = sys.argv[1:]
    print(keygen_seed(mnemonic, passphrase, path, int(alg, 0)).hex())
