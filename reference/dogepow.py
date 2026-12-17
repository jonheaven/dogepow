"""Reference functions for the DogePoW draft spec (SPEC.md). Pure Python, no dependencies.

Byte orders follow Bitcoin/Dogecoin: block hashes, merkle roots and the work hash are kept in
internal (little-endian) order; the hash is compared to the target as a little-endian integer.
"""
import hashlib, struct

MAGIC = b"DPW"
PROTOCOL_VERSION = 1
NETWORK = {"mainnet": 1, "testnet": 2, "regtest": 3}
SCRIPT_P2PKH, SCRIPT_P2SH = 0, 1
COINB2 = b"\x00"                       # stratum coinb2 must be non-empty for ESP-Miner
VERSION_BASE, VERSION_ROLL_MASK = 0x20000000, 0x1FFFE000   # BIP320
DIFF1_TARGET = 0xFFFF << 208
SEC_CLAIM, SEC_EDICT, SEC_POINTER = 1, 2, 3

def sha256d(b: bytes) -> bytes:
    return hashlib.sha256(hashlib.sha256(b).digest()).digest()

def coinb1(network: str, script_type: int, hash160: bytes) -> bytes:
    """What the stratum bridge sends as coinb1: binds the work to one payout script."""
    assert script_type in (SCRIPT_P2PKH, SCRIPT_P2SH) and len(hash160) == 20
    return MAGIC + bytes([PROTOCOL_VERSION, NETWORK[network], script_type]) + hash160

def preimage(network, script_type, hash160, extranonce1: bytes, extranonce2: bytes) -> bytes:
    assert len(extranonce1) == 4 and len(extranonce2) == 4
    return coinb1(network, script_type, hash160) + extranonce1 + extranonce2 + COINB2

def target_to_bits(target: int) -> int:
    """Bitcoin compact encoding."""
    size = (target.bit_length() + 7) // 8
    if size <= 3:
        mant = target << (8 * (3 - size))
    else:
        mant = target >> (8 * (size - 3))
    if mant & 0x800000:
        mant >>= 8; size += 1
    return (size << 24) | mant

def bits_to_target(bits: int) -> int:
    size, mant = bits >> 24, bits & 0x7FFFFF
    return mant >> (8 * (3 - size)) if size <= 3 else mant << (8 * (size - 3))

def header(version: int, anchor_hash_internal: bytes, merkle_root: bytes, time: int, bits: int, nonce: int) -> bytes:
    assert len(anchor_hash_internal) == 32 and len(merkle_root) == 32
    return struct.pack("<I", version) + anchor_hash_internal + merkle_root + struct.pack("<III", time, bits, nonce)

def work_hash(hdr: bytes) -> int:
    return int.from_bytes(sha256d(hdr), "little")

def version_ok(v: int) -> bool:
    return (v & ~VERSION_ROLL_MASK) == VERSION_BASE

def varint(n: int) -> bytes:
    out = bytearray()
    while True:
        b = n & 0x7F; n >>= 7
        out.append(b | (0x80 if n else 0))
        if not n: return bytes(out)

def claim_section(out: int, version: int, anchor_height: int, time: int, en1: bytes, en2: bytes, nonce: int) -> bytes:
    return bytes([SEC_CLAIM, out]) + struct.pack("<III", version, anchor_height, time) + en1 + en2 + struct.pack("<I", nonce)

def op_return(*sections: bytes) -> bytes:
    payload = MAGIC + bytes([PROTOCOL_VERSION]) + b"".join(sections)
    assert len(payload) <= 80, "Dogecoin relays at most 80 bytes of OP_RETURN data"
    push = bytes([len(payload)]) if len(payload) < 0x4C else bytes([0x4C, len(payload)])
    return b"\x6a" + push + payload
