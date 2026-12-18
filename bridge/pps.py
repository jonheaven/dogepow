"""DogePoW Pay-Per-Share (PPS) engine, pool hot wallet, SQLite accounting, and local HTTP JSON API.

Pure Python (standard library only). Supports both $WORK (token_id = 0) and all deployed DogePoW
tokens (token_id > 0) across Stratum (hardware/ASIC) and browser/phone mining, with a 2% pool fee
(miners receive 98% of exact integer expected share value).
"""
from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import math
import os
import sqlite3
import struct
import subprocess
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Callable

import dogepow as d
import indexer as ref

# ---------- constants ----------

PPS_FEE_BPS = 200  # 2.00% pool fee -> miners receive 98.00%
PPS_FEE_PERCENT = 2
DUST_KOINU = 1_000_000  # 0.01 DOGE output for DogePoW assets
DEFAULT_FEE_KOINU = 1_000_000  # 0.01 DOGE conservative tx fee (~1 DOGE/kB min relay on Dogecoin)
DEFAULT_WALLET_PATH = (
    r"C:\ProgramData\dogepow-pool\pps-wallet.json"
    if os.name == "nt"
    else os.path.expanduser("~/.dogepow-pool/pps-wallet.json")
)
DEFAULT_DB_PATH = (
    r"C:\ProgramData\dogepow-pool\pps.db"
    if os.name == "nt"
    else os.path.expanduser("~/.dogepow-pool/pps.db")
)

B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
VERSIONS = {"mainnet": (0x1E, 0x16), "testnet": (0x71, 0xC4), "regtest": (0x6F, 0xC4)}
WIF_VERSION = {"mainnet": 0x9E, "testnet": 0xF1, "regtest": 0xF1}

# secp256k1 curve parameters
_P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
_GX = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
_GY = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8
_G = (_GX, _GY)


# ---------- base58 / address / hash160 ----------

def b58encode(raw: bytes) -> str:
    n = int.from_bytes(raw, "big")
    out = []
    while n:
        n, r = divmod(n, 58)
        out.append(B58[r])
    pad = len(raw) - len(raw.lstrip(b"\x00"))
    return "1" * pad + "".join(reversed(out))


def b58decode(s: str) -> bytes:
    n = 0
    for c in s:
        idx = B58.find(c)
        if idx < 0:
            raise ValueError("invalid base58 character")
        n = n * 58 + idx
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big") if n else b""
    pad = len(s) - len(s.lstrip("1"))
    return b"\x00" * pad + raw


def b58check_encode(payload: bytes) -> str:
    chk = hashlib.sha256(hashlib.sha256(payload).digest()).digest()[:4]
    return b58encode(payload + chk)


def b58check_decode(s: str) -> bytes:
    raw = b58decode(s)
    if len(raw) < 5:
        raise ValueError("too short")
    payload, chk = raw[:-4], raw[-4:]
    if hashlib.sha256(hashlib.sha256(payload).digest()).digest()[:4] != chk:
        raise ValueError("bad checksum")
    return payload


def decode_address(addr: str, network: str) -> tuple[int, bytes]:
    payload = b58check_decode(addr)
    if len(payload) != 21:
        raise ValueError("bad address length")
    p2pkh, p2sh = VERSIONS[network]
    if payload[0] == p2pkh:
        return d.SCRIPT_P2PKH, payload[1:]
    if payload[0] == p2sh:
        return d.SCRIPT_P2SH, payload[1:]
    raise ValueError(f"not a {network} Dogecoin address")


def encode_address(script_type: int, h160: bytes, network: str) -> str:
    ver = VERSIONS[network][0 if script_type == d.SCRIPT_P2PKH else 1]
    return b58check_encode(bytes([ver]) + h160)


def payout_script(script_type: int, h160: bytes) -> bytes:
    if script_type == d.SCRIPT_P2PKH:
        return b"\x76\xa9\x14" + h160 + b"\x88\xac"
    return b"\xa9\x14" + h160 + b"\x87"


def hash160(data: bytes) -> bytes:
    s = hashlib.sha256(data).digest()
    r = hashlib.new("ripemd160")
    r.update(s)
    return r.digest()


# ---------- pure-Python secp256k1 & RFC 6979 ECDSA ----------

def _point_add(p1: tuple[int, int] | None, p2: tuple[int, int] | None) -> tuple[int, int] | None:
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2:
        if (y1 + y2) % _P == 0:
            return None
        lam = (3 * x1 * x1) * pow(2 * y1, _P - 2, _P) % _P
    else:
        lam = (y2 - y1) * pow(x2 - x1, _P - 2, _P) % _P
    x3 = (lam * lam - x1 - x2) % _P
    y3 = (lam * (x1 - x3) - y1) % _P
    return (x3, y3)


def _point_mul(k: int, p: tuple[int, int] = _G) -> tuple[int, int]:
    res = None
    addend: tuple[int, int] | None = p
    while k:
        if k & 1:
            res = _point_add(res, addend)
        addend = _point_add(addend, addend)
        k >>= 1
    assert res is not None
    return res


def privkey_to_compressed_pubkey(priv_int: int) -> bytes:
    x, y = _point_mul(priv_int)
    prefix = b"\x02" if (y & 1) == 0 else b"\x03"
    return prefix + x.to_bytes(32, "big")


def _rfc6979_k(priv_int: int, z_bytes: bytes) -> int:
    x = priv_int.to_bytes(32, "big")
    h1 = z_bytes
    v = b"\x01" * 32
    k = b"\x00" * 32
    k = hmac.new(k, v + b"\x00" + x + h1, hashlib.sha256).digest()
    v = hmac.new(k, v, hashlib.sha256).digest()
    k = hmac.new(k, v + b"\x01" + x + h1, hashlib.sha256).digest()
    v = hmac.new(k, v, hashlib.sha256).digest()
    while True:
        v = hmac.new(k, v, hashlib.sha256).digest()
        cand = int.from_bytes(v, "big")
        if 1 <= cand < _N:
            return cand
        k = hmac.new(k, v + b"\x00", hashlib.sha256).digest()
        v = hmac.new(k, v, hashlib.sha256).digest()


def _der_int(val: int) -> bytes:
    b = val.to_bytes((val.bit_length() + 7) // 8 or 1, "big")
    if b[0] & 0x80:
        b = b"\x00" + b
    return b"\x02" + bytes([len(b)]) + b


def sign_ecdsa_der(priv_int: int, sighash32: bytes) -> bytes:
    z = int.from_bytes(sighash32, "big") % _N
    while True:
        k = _rfc6979_k(priv_int, sighash32)
        rx, _ = _point_mul(k)
        r = rx % _N
        if r == 0:
            continue
        s = (pow(k, _N - 2, _N) * (z + r * priv_int)) % _N
        if s == 0:
            continue
        if s > _N // 2:  # BIP 62 low-S canonical signature
            s = _N - s
        body = _der_int(r) + _der_int(s)
        return b"\x30" + bytes([len(body)]) + body


# ---------- legacy Dogecoin P2PKH tx builder & signer ----------

def _compact_size(n: int) -> bytes:
    if n < 0xFD:
        return bytes([n])
    if n <= 0xFFFF:
        return b"\xfd" + struct.pack("<H", n)
    if n <= 0xFFFFFFFF:
        return b"\xfe" + struct.pack("<I", n)
    return b"\xff" + struct.pack("<Q", n)


def _push_data(data: bytes) -> bytes:
    n = len(data)
    if n < 0x4C:
        return bytes([n]) + data
    if n <= 0xFF:
        return b"\x4c" + bytes([n]) + data
    return b"\x4d" + struct.pack("<H", n) + data


def build_and_sign_p2pkh_tx(
    inputs: list[tuple[str, int, bytes]],
    outputs: list[tuple[int, bytes]],
    priv_int: int,
    pubkey: bytes,
) -> bytes:
    """Build and sign a legacy Dogecoin transaction where every input is P2PKH owned by priv_int.

    inputs:  list of (txid_display_hex, vout, prev_script_pubkey)
    outputs: list of (value_koinu, script_pubkey)
    """
    version = struct.pack("<I", 1)
    locktime = struct.pack("<I", 0)
    out_bytes = _compact_size(len(outputs)) + b"".join(
        struct.pack("<Q", val) + _compact_size(len(spk)) + spk for val, spk in outputs
    )
    sigs: list[bytes] = []
    for idx in range(len(inputs)):
        in_parts = [_compact_size(len(inputs))]
        for j, (txid_hex, vout, spk) in enumerate(inputs):
            prev_txid = bytes.fromhex(txid_hex)[::-1]
            script = spk if j == idx else b""
            in_parts.append(prev_txid + struct.pack("<I", vout) + _compact_size(len(script)) + script + b"\xff\xff\xff\xff")
        preimage = version + b"".join(in_parts) + out_bytes + locktime + struct.pack("<I", 1)  # SIGHASH_ALL
        sighash = d.sha256d(preimage)
        sig = sign_ecdsa_der(priv_int, sighash) + b"\x01"
        sigs.append(_push_data(sig) + _push_data(pubkey))

    final_in = [_compact_size(len(inputs))]
    for (txid_hex, vout, _), script_sig in zip(inputs, sigs):
        prev_txid = bytes.fromhex(txid_hex)[::-1]
        final_in.append(prev_txid + struct.pack("<I", vout) + _compact_size(len(script_sig)) + script_sig + b"\xff\xff\xff\xff")
    return version + b"".join(final_in) + out_bytes + locktime


def edict_section(out: int, amount: int) -> bytes:
    return bytes([d.SEC_EDICT]) + d.varint(out) + d.varint(amount)


def pointer_section(out: int) -> bytes:
    return bytes([d.SEC_POINTER]) + d.varint(out)


# ---------- pool hot wallet ----------

class PpsWallet:
    """Dedicated Dogecoin P2PKH hot wallet for PPS pool claims and payouts. Stored outside git."""

    def __init__(self, path: str, network: str = "mainnet"):
        self.path = path
        self.network = network
        self._priv_int: int = 0
        self.pubkey: bytes = b""
        self.hash160: bytes = b""
        self.script_type: int = d.SCRIPT_P2PKH
        self.address: str = ""
        self._load_or_create()

    def _load_or_create(self) -> None:
        os.makedirs(os.path.dirname(os.path.abspath(self.path)), exist_ok=True)
        if os.path.exists(self.path):
            with open(self.path, "r", encoding="utf-8") as f:
                data = json.load(f)
            wif = data["wif"]
            raw = b58check_decode(wif)
            if len(raw) != 34 or raw[-1] != 0x01:
                raise ValueError("PPS wallet WIF must be a compressed key")
            self._priv_int = int.from_bytes(raw[1:33], "big")
            self.pubkey = privkey_to_compressed_pubkey(self._priv_int)
            self.hash160 = hash160(self.pubkey)
            self.address = encode_address(d.SCRIPT_P2PKH, self.hash160, self.network)
            if data.get("network") == self.network and data.get("address") != self.address:
                raise ValueError("PPS wallet address mismatch")
            return

        # Generate fresh secp256k1 private key
        while True:
            cand = int.from_bytes(os.urandom(32), "big")
            if 1 <= cand < _N:
                self._priv_int = cand
                break
        self.pubkey = privkey_to_compressed_pubkey(self._priv_int)
        self.hash160 = hash160(self.pubkey)
        self.address = encode_address(d.SCRIPT_P2PKH, self.hash160, self.network)
        wif_payload = bytes([WIF_VERSION[self.network]]) + self._priv_int.to_bytes(32, "big") + b"\x01"
        wif = b58check_encode(wif_payload)
        payload = {
            "network": self.network,
            "address": self.address,
            "pubkey_hex": self.pubkey.hex(),
            "hash160_hex": self.hash160.hex(),
            "wif": wif,
            "created": int(time.time()),
        }
        tmp = self.path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(payload, f, indent=2)
        os.replace(tmp, self.path)
        self._restrict_permissions()

    def _restrict_permissions(self) -> None:
        try:
            if os.name == "nt":
                user = os.environ.get("USERNAME") or ""
                if user:
                    subprocess.run(
                        ["icacls", self.path, "/inheritance:r", "/grant:r", f"{user}:(R,W)", "SYSTEM:(F)"],
                        capture_output=True,
                        timeout=10,
                    )
            else:
                os.chmod(self.path, 0o600)
        except Exception:
            pass

    def script_pubkey(self) -> bytes:
        return payout_script(self.script_type, self.hash160)

    def sign_tx(self, inputs: list[tuple[str, int, bytes]], outputs: list[tuple[int, bytes]]) -> bytes:
        return build_and_sign_p2pkh_tx(inputs, outputs, self._priv_int, self.pubkey)


# ---------- exact integer PPS math ----------

def compute_pps_credit(current_reward: int, full_target: int, share_target: int, fee_bps: int = PPS_FEE_BPS) -> int:
    """Exact integer PPS credit for one accepted share (no floating-point drift).

    Smaller target = harder. Probability a valid share also hits full network difficulty is
    full_target / share_target (capped at 1 when share_target <= full_target).
    Miner receives (10000 - fee_bps) / 10000 of expected reward (98% at 2% fee).
    """
    if current_reward <= 0 or full_target <= 0 or share_target <= 0:
        return 0
    keep_bps = max(0, 10_000 - fee_bps)
    if share_target <= full_target:
        return (current_reward * keep_bps) // 10_000
    return (current_reward * full_target * keep_bps) // (share_target * 10_000)


def min_payout_for_token(token_id: int, divisibility: int = 8, per_claim: int = 0) -> int:
    """Minimum pending balance (base units) before a miner can withdraw on-chain."""
    if token_id == 0:
        return 1 * (10 ** 8)  # 1 WORK (1% of a 100 WORK claim)
    unit = 10 ** min(max(divisibility, 0), 8)
    if per_claim > 0:
        return max(1, min(max(1, per_claim // 100), 1 * unit))
    return max(1, 1 * unit)


def browser_share_target(full_target: int, reward: int, device: str = "cpu", max_target: int = d.DIFF1_TARGET) -> int:
    """Pick a browser-friendly share target so phones/CPUs/GPUs get steady accepted shares
    while ensuring credit >= 1 base unit whenever possible.
    """
    # Browser CPU: ~500 kH/s -> ~4M hashes/share (~8s) -> diff ~0.001 -> target = DIFF1_TARGET * 1000
    # Browser GPU: ~20 MH/s -> ~80M hashes/share (~4s) -> diff ~0.02 -> target = DIFF1_TARGET * 50
    max_256 = (1 << 256) - 1
    if device == "gpu":
        desired = min(max_256, d.DIFF1_TARGET * 50)
    else:
        desired = min(max_256, d.DIFF1_TARGET * 1000)
    # Never easier than what still produces >= 1 base unit of PPS credit (when reward > 0)
    if reward > 0 and full_target > 0:
        max_paying = (reward * full_target * (10_000 - PPS_FEE_BPS)) // 10_000
        if max_paying > 0:
            desired = min(desired, max_paying)
    # Never harder than full_target (unless full_target itself is huge)
    return max(full_target, min(desired, max_256))


# ---------- SQLite PPS accounting ----------

class PpsStore:
    def __init__(self, db_path: str):
        self.db_path = db_path
        os.makedirs(os.path.dirname(os.path.abspath(db_path)), exist_ok=True)
        self.conn = sqlite3.connect(db_path, timeout=30, isolation_level=None, check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA journal_mode=WAL")
        self.conn.execute("PRAGMA synchronous=NORMAL")
        self._init_schema()

    def _init_schema(self) -> None:
        self.conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS pps_shares (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                work_hash TEXT UNIQUE NOT NULL,
                address TEXT NOT NULL,
                token_id INTEGER NOT NULL,
                ticker TEXT NOT NULL,
                anchor_height INTEGER NOT NULL,
                share_target TEXT NOT NULL,
                full_target TEXT NOT NULL,
                reward TEXT NOT NULL,
                credit TEXT NOT NULL,
                is_solution INTEGER NOT NULL DEFAULT 0,
                source TEXT NOT NULL DEFAULT 'stratum',
                created_at INTEGER NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_pps_shares_addr ON pps_shares(address, token_id);
            CREATE INDEX IF NOT EXISTS idx_pps_shares_time ON pps_shares(created_at);

            CREATE TABLE IF NOT EXISTS pps_balances (
                address TEXT NOT NULL,
                token_id INTEGER NOT NULL,
                ticker TEXT NOT NULL,
                divisibility INTEGER NOT NULL DEFAULT 8,
                earned TEXT NOT NULL DEFAULT '0',
                paid TEXT NOT NULL DEFAULT '0',
                pending TEXT NOT NULL DEFAULT '0',
                shares INTEGER NOT NULL DEFAULT 0,
                updated_at INTEGER NOT NULL,
                PRIMARY KEY (address, token_id)
            );

            CREATE TABLE IF NOT EXISTS pps_pool_solutions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                work_hash TEXT UNIQUE NOT NULL,
                token_id INTEGER NOT NULL,
                ticker TEXT NOT NULL,
                anchor_height INTEGER NOT NULL,
                claim_by_height INTEGER NOT NULL,
                payload_json TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'queued',
                claim_txid TEXT,
                error TEXT,
                created_at INTEGER NOT NULL,
                updated_at INTEGER NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_pps_sol_status ON pps_pool_solutions(status, anchor_height);

            CREATE TABLE IF NOT EXISTS pps_payouts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                address TEXT NOT NULL,
                token_id INTEGER NOT NULL,
                ticker TEXT NOT NULL,
                amount TEXT NOT NULL,
                status TEXT NOT NULL,
                txid TEXT,
                error TEXT,
                created_at INTEGER NOT NULL,
                updated_at INTEGER NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_pps_payouts_addr ON pps_payouts(address, created_at);
            """
        )

    def record_share(
        self,
        *,
        work_hash: str,
        address: str,
        token_id: int,
        ticker: str,
        divisibility: int,
        anchor_height: int,
        share_target: int,
        full_target: int,
        reward: int,
        credit: int,
        is_solution: bool,
        source: str,
        solution_payload: dict | None = None,
        claim_by_height: int = 0,
    ) -> tuple[bool, int, int, int]:
        """Atomically deduplicate and record a PPS share.

        Returns (accepted, new_pending, new_earned, new_shares).
        If work_hash already exists, returns (False, current_pending, current_earned, current_shares).
        """
        now = int(time.time())
        cur = self.conn.cursor()
        cur.execute("BEGIN IMMEDIATE")
        try:
            exists = cur.execute("SELECT 1 FROM pps_shares WHERE work_hash = ?", (work_hash,)).fetchone()
            if exists:
                row = cur.execute(
                    "SELECT pending, earned, shares FROM pps_balances WHERE address = ? AND token_id = ?",
                    (address, token_id),
                ).fetchone()
                cur.execute("ROLLBACK")
                if row:
                    return False, int(row["pending"]), int(row["earned"]), int(row["shares"])
                return False, 0, 0, 0

            cur.execute(
                """INSERT INTO pps_shares
                   (work_hash, address, token_id, ticker, anchor_height, share_target, full_target, reward, credit, is_solution, source, created_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    work_hash, address, token_id, ticker, anchor_height,
                    f"{share_target:064x}", f"{full_target:064x}", str(reward), str(credit),
                    1 if is_solution else 0, source, now,
                ),
            )
            row = cur.execute(
                "SELECT earned, paid, pending, shares FROM pps_balances WHERE address = ? AND token_id = ?",
                (address, token_id),
            ).fetchone()
            if row:
                new_earned = int(row["earned"]) + credit
                new_pending = int(row["pending"]) + credit
                new_shares = int(row["shares"]) + 1
                cur.execute(
                    """UPDATE pps_balances
                       SET ticker = ?, divisibility = ?, earned = ?, pending = ?, shares = ?, updated_at = ?
                       WHERE address = ? AND token_id = ?""",
                    (ticker, divisibility, str(new_earned), str(new_pending), new_shares, now, address, token_id),
                )
            else:
                new_earned = credit
                new_pending = credit
                new_shares = 1
                cur.execute(
                    """INSERT INTO pps_balances
                       (address, token_id, ticker, divisibility, earned, paid, pending, shares, updated_at)
                       VALUES (?, ?, ?, ?, ?, '0', ?, 1, ?)""",
                    (address, token_id, ticker, divisibility, str(new_earned), str(new_pending), now),
                )

            if is_solution and solution_payload is not None:
                cur.execute(
                    """INSERT OR IGNORE INTO pps_pool_solutions
                       (work_hash, token_id, ticker, anchor_height, claim_by_height, payload_json, status, created_at, updated_at)
                       VALUES (?, ?, ?, ?, ?, ?, 'queued', ?, ?)""",
                    (work_hash, token_id, ticker, anchor_height, claim_by_height, json.dumps(solution_payload), now, now),
                )
            cur.execute("COMMIT")
            return True, new_pending, new_earned, new_shares
        except Exception:
            cur.execute("ROLLBACK")
            raise

    def begin_withdrawal(
        self, address: str, token_id: int, min_payout: int, requested_amount: int | None = None
    ) -> tuple[int, int, str, int]:
        """Atomically check threshold, debit pending, and create a pending payout row.

        Returns (payout_id, amount, ticker, divisibility) or raises ValueError.
        """
        now = int(time.time())
        cur = self.conn.cursor()
        cur.execute("BEGIN IMMEDIATE")
        try:
            row = cur.execute(
                "SELECT ticker, divisibility, paid, pending FROM pps_balances WHERE address = ? AND token_id = ?",
                (address, token_id),
            ).fetchone()
            if not row:
                cur.execute("ROLLBACK")
                raise ValueError("No PPS balance found for this address and token.")
            pending = int(row["pending"])
            paid = int(row["paid"])
            ticker = str(row["ticker"])
            divisibility = int(row["divisibility"])
            amount = pending if requested_amount is None else int(requested_amount)
            if amount <= 0 or amount > pending:
                cur.execute("ROLLBACK")
                raise ValueError("Insufficient pending PPS balance.")
            if amount < min_payout:
                cur.execute("ROLLBACK")
                raise ValueError(f"Minimum withdrawal for {ticker} is {min_payout / (10 ** divisibility):g} {ticker}.")
            # Ensure no concurrent pending payout for the same address+token
            inflight = cur.execute(
                "SELECT 1 FROM pps_payouts WHERE address = ? AND token_id = ? AND status = 'pending'",
                (address, token_id),
            ).fetchone()
            if inflight:
                cur.execute("ROLLBACK")
                raise ValueError("A withdrawal is already in progress for this address and token.")

            new_pending = pending - amount
            new_paid = paid + amount
            cur.execute(
                "UPDATE pps_balances SET pending = ?, paid = ?, updated_at = ? WHERE address = ? AND token_id = ?",
                (str(new_pending), str(new_paid), now, address, token_id),
            )
            cur.execute(
                """INSERT INTO pps_payouts (address, token_id, ticker, amount, status, created_at, updated_at)
                   VALUES (?, ?, ?, ?, 'pending', ?, ?)""",
                (address, token_id, ticker, str(amount), now, now),
            )
            payout_id = int(cur.lastrowid)
            cur.execute("COMMIT")
            return payout_id, amount, ticker, divisibility
        except Exception:
            try:
                cur.execute("ROLLBACK")
            except Exception:
                pass
            raise

    def complete_withdrawal(self, payout_id: int, txid: str) -> None:
        now = int(time.time())
        self.conn.execute(
            "UPDATE pps_payouts SET status = 'sent', txid = ?, updated_at = ? WHERE id = ?",
            (txid, now, payout_id),
        )

    def rollback_withdrawal(self, payout_id: int, address: str, token_id: int, amount: int, error: str) -> None:
        now = int(time.time())
        cur = self.conn.cursor()
        cur.execute("BEGIN IMMEDIATE")
        try:
            row = cur.execute(
                "SELECT paid, pending FROM pps_balances WHERE address = ? AND token_id = ?",
                (address, token_id),
            ).fetchone()
            if row:
                new_pending = int(row["pending"]) + amount
                new_paid = max(0, int(row["paid"]) - amount)
                cur.execute(
                    "UPDATE pps_balances SET pending = ?, paid = ?, updated_at = ? WHERE address = ? AND token_id = ?",
                    (str(new_pending), str(new_paid), now, address, token_id),
                )
            cur.execute(
                "UPDATE pps_payouts SET status = 'failed', error = ?, updated_at = ? WHERE id = ?",
                (error[:300], now, payout_id),
            )
            cur.execute("COMMIT")
        except Exception:
            cur.execute("ROLLBACK")
            raise

    def miner_summary(self, address: str, token_meta_fn: Callable[[int], dict | None]) -> dict:
        rows = self.conn.execute(
            "SELECT token_id, ticker, divisibility, earned, paid, pending, shares, updated_at FROM pps_balances WHERE address = ? ORDER BY token_id ASC",
            (address,),
        ).fetchall()
        balances = []
        for r in rows:
            tid = int(r["token_id"])
            div = int(r["divisibility"])
            meta = token_meta_fn(tid)
            per_claim = int(meta.get("per_claim", 0)) if meta else 0
            mp = min_payout_for_token(tid, div, per_claim)
            pending = int(r["pending"])
            balances.append({
                "tokenId": tid,
                "ticker": str(r["ticker"]),
                "divisibility": div,
                "earned": str(r["earned"]),
                "paid": str(r["paid"]),
                "pending": str(pending),
                "shares": int(r["shares"]),
                "minPayout": str(mp),
                "canWithdraw": pending >= mp,
                "updatedAt": int(r["updated_at"]),
            })
        payouts = [
            {
                "id": int(p["id"]),
                "tokenId": int(p["token_id"]),
                "ticker": str(p["ticker"]),
                "amount": str(p["amount"]),
                "status": str(p["status"]),
                "txid": p["txid"],
                "error": p["error"],
                "createdAt": int(p["created_at"]),
            }
            for p in self.conn.execute(
                "SELECT id, token_id, ticker, amount, status, txid, error, created_at FROM pps_payouts WHERE address = ? ORDER BY id DESC LIMIT 20",
                (address,),
            ).fetchall()
        ]
        return {"balances": balances, "recentPayouts": payouts}

    def list_queued_solutions(self, limit: int = 20) -> list[dict]:
        rows = self.conn.execute(
            "SELECT id, work_hash, token_id, ticker, anchor_height, claim_by_height, payload_json, status FROM pps_pool_solutions WHERE status = 'queued' ORDER BY anchor_height ASC LIMIT ?",
            (limit,),
        ).fetchall()
        return [
            {
                "id": int(r["id"]),
                "work_hash": str(r["work_hash"]),
                "token_id": int(r["token_id"]),
                "ticker": str(r["ticker"]),
                "anchor_height": int(r["anchor_height"]),
                "claim_by_height": int(r["claim_by_height"]),
                "payload": json.loads(r["payload_json"]),
            }
            for r in rows
        ]

    def mark_solution(self, sol_id: int, status: str, claim_txid: str | None = None, error: str | None = None) -> None:
        now = int(time.time())
        self.conn.execute(
            "UPDATE pps_pool_solutions SET status = ?, claim_txid = COALESCE(?, claim_txid), error = ?, updated_at = ? WHERE id = ?",
            (status, claim_txid, (error or "")[:300] or None, now, sol_id),
        )

    def stats(self) -> dict:
        now = int(time.time())
        total_shares = int(self.conn.execute("SELECT COUNT(*) FROM pps_shares").fetchone()[0])
        shares_24h = int(self.conn.execute("SELECT COUNT(*) FROM pps_shares WHERE created_at >= ?", (now - 86400,)).fetchone()[0])
        active_miners_10m = int(
            self.conn.execute("SELECT COUNT(DISTINCT address) FROM pps_shares WHERE created_at >= ?", (now - 600,)).fetchone()[0]
        )
        # Approximate PPS hashrate over last 10m from accepted share targets: sum(2^256 / (target+1)) / 600
        recent_targets = self.conn.execute(
            "SELECT share_target FROM pps_shares WHERE created_at >= ?", (now - 600,)
        ).fetchall()
        hashes_10m = 0.0
        two256 = float(1 << 256)
        for r in recent_targets:
            t = int(r["share_target"], 16)
            if t > 0:
                hashes_10m += two256 / float(t + 1)
        pps_hashrate_10m = round(hashes_10m / 600.0)

        sol_counts = {
            str(r["status"]): int(r["c"])
            for r in self.conn.execute("SELECT status, COUNT(*) AS c FROM pps_pool_solutions GROUP BY status").fetchall()
        }
        bal_rows = self.conn.execute("SELECT token_id, ticker, divisibility, earned, paid, pending FROM pps_balances").fetchall()
        by_tok: dict[int, dict[str, Any]] = {}
        for r in bal_rows:
            tid = int(r["token_id"])
            acc = by_tok.setdefault(tid, {"tokenId": tid, "ticker": str(r["ticker"]), "divisibility": int(r["divisibility"]), "earned": 0, "paid": 0, "pending": 0})
            acc["earned"] += int(r["earned"])
            acc["paid"] += int(r["paid"])
            acc["pending"] += int(r["pending"])
        tokens_summary = [
            {**v, "earned": str(v["earned"]), "paid": str(v["paid"]), "pending": str(v["pending"])}
            for _, v in sorted(by_tok.items())
        ]
        return {
            "totalShares": total_shares,
            "shares24h": shares_24h,
            "activePpsMiners": active_miners_10m,
            "ppsHashrate10m": pps_hashrate_10m,
            "queuedSolutions": sol_counts.get("queued", 0),
            "claimedSolutions": sol_counts.get("claimed", 0),
            "expiredSolutions": sol_counts.get("expired", 0),
            "tokens": tokens_summary,
        }


# ---------- TDE client helper (for pool wallet UTXOs & deployed tokens) ----------

class TdeClient:
    def __init__(self, base_url: str | None = None, api_key: str | None = None):
        self.base_url = (base_url or os.environ.get("TDE_API") or "http://127.0.0.1:8787/v1").rstrip("/")
        self.api_key = api_key or os.environ.get("TDE_API_KEY") or ""

    def get(self, path: str, timeout: float = 8.0) -> Any:
        url = f"{self.base_url}/{path.lstrip('/')}"
        req = urllib.request.Request(url)
        if self.api_key:
            req.add_header("x-api-key", self.api_key)
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return json.load(r)


# ---------- PPS Engine (ties wallet, DB, verification, claiming & payouts together) ----------

class PpsEngine:
    def __init__(
        self,
        *,
        network: str,
        wallet_path: str,
        db_path: str,
        node_call: Callable[..., Any] | None = None,
        get_tip: Callable[[], dict | None] | None = None,
        get_token_info: Callable[[int | str], dict | None] | None = None,
        tde_client: TdeClient | None = None,
        launch_height: int | None = None,
        fee_bps: int = PPS_FEE_BPS,
    ):
        self.network = network
        self.wallet = PpsWallet(wallet_path, network)
        self.store = PpsStore(db_path)
        self.node_call = node_call
        self.get_tip = get_tip
        self.get_token_info = get_token_info
        self.tde = tde_client or TdeClient()
        self.launch_height = launch_height if launch_height is not None else (ref.MAINNET_LAUNCH if network == "mainnet" else 0)
        self.fee_bps = fee_bps
        self._payout_lock = asyncio.Lock()
        self._spent_outpoints: dict[str, float] = {}  # outpoint -> monotonic spend time (prevents mempool double-spend)

    def _anchor_window(self) -> int:
        return ref.PARAMS.get(self.network, ref.PARAMS["mainnet"])["anchor_window"]

    def _token_meta(self, token_ref: int | str) -> dict | None:
        if self.get_token_info:
            return self.get_token_info(token_ref)
        if str(token_ref) in ("0", "WORK", "work"):
            p = ref.PARAMS.get(self.network, ref.PARAMS["mainnet"])
            return {
                "token_id": 0, "ticker": "WORK", "divisibility": 8,
                "reward": p["reward"], "per_claim": p["reward"],
                "full_target": ref.rounded(p["start_target"]),
                "bits": d.target_to_bits(ref.rounded(p["start_target"])),
                "claim_work": 0, "minted_out": False,
            }
        return None

    def make_browser_job(self, token_ref: int | str, miner_address: str | None = None, device: str = "cpu") -> dict:
        if miner_address:
            decode_address(miner_address, self.network)
        meta = self._token_meta(token_ref)
        if not meta:
            raise ValueError(f"Unknown DogePoW token: {token_ref}")
        tip = self.get_tip() if self.get_tip else None
        if not tip:
            raise RuntimeError("Chain tip unavailable")
        height = int(tip["height"])
        launched = height >= self.launch_height
        full_target = int(meta["full_target"])
        bits = int(meta["bits"])
        reward = int(meta["reward"])
        max_target = ref.PARAMS.get(self.network, ref.PARAMS["mainnet"])["max_target"]
        share_target = browser_share_target(full_target, reward, device=device, max_target=max_target)
        expected_credit = compute_pps_credit(reward, full_target, share_target, self.fee_bps)
        share_diff = float(d.DIFF1_TARGET) / float(max(share_target, 1))
        claim_work = int(meta.get("claim_work", 0) or 0)
        live = launched and not meta.get("minted_out", False) and claim_work == 0
        reason = None
        if not launched:
            reason = f"DogePoW launches at block {self.launch_height:,}"
        elif meta.get("minted_out"):
            reason = f"{meta['ticker']} is minted out"
        elif claim_work > 0:
            reason = f"PPS is only available for pure PoW tokens (claim_work = 0); use Solo mode for {meta['ticker']}"
        return {
            "tokenId": int(meta["token_id"]),
            "ticker": str(meta["ticker"]),
            "divisibility": int(meta.get("divisibility", 8)),
            "live": live,
            "launch": self.launch_height,
            "indexed": height,
            "anchorHeight": height,
            "anchorHash": str(tip["hash"]).lower(),
            "anchorTime": int(tip["time"]),
            "bits": bits,
            "targetHex": f"{share_target:064x}",
            "shareTargetHex": f"{share_target:064x}",
            "fullTargetHex": f"{full_target:064x}",
            "shareDifficulty": share_diff,
            "poolAddress": self.wallet.address,
            "poolHash160": self.wallet.hash160.hex(),
            "reward": str(reward),
            "expectedCreditPerShare": str(expected_credit),
            "feePercent": self.fee_bps / 100.0,
            "claimWork": str(meta.get("claim_work", 0)),
            "benchmark": not live,
            "reason": reason,
            "blocksToLaunch": max(0, self.launch_height - height),
        }

    def verify_and_record_share(
        self,
        *,
        address: str,
        token_id: int,
        anchor_height: int,
        anchor_hash: str,
        anchor_time: int,
        version: int,
        ntime: int,
        en1: bytes,
        en2: bytes,
        nonce: int,
        bits: int,
        share_target: int,
        source: str = "browser",
        allow_prelaunch: bool = False,
    ) -> dict:
        """Cryptographically verify a PPS share hashed to the pool wallet, deduplicate, and credit 98%."""
        decode_address(address, self.network)
        meta = self._token_meta(token_id)
        if not meta:
            raise ValueError(f"Unknown token_id {token_id}")
        if meta.get("minted_out"):
            raise ValueError(f"{meta['ticker']} is minted out")
        if int(meta.get("claim_work", 0) or 0) > 0:
            raise ValueError(f"PPS is only available for pure PoW tokens (claim_work = 0); use Solo mode for {meta['ticker']}")
        if share_target <= 0 or share_target > ((1 << 256) - 1):
            raise ValueError("Invalid share target")
        tip = self.get_tip() if self.get_tip else None
        tip_height = int(tip["height"]) if tip else anchor_height
        if not allow_prelaunch and anchor_height < self.launch_height:
            raise ValueError(f"DogePoW has not launched yet (launches at block {self.launch_height:,})")
        window = self._anchor_window()
        if anchor_height > tip_height or tip_height - anchor_height > window:
            raise ValueError("Anchor height is outside the valid window")
        if len(en1) != 4 or len(en2) != 4:
            raise ValueError("Invalid extranonce length")
        if not d.version_ok(version):
            raise ValueError("Invalid header version")
        if not (anchor_time <= ntime <= anchor_time + ref.TIME_WINDOW):
            raise ValueError("Header timestamp outside valid window")

        # Verify merkle root binds to POOL wallet address (not the miner's address)
        if token_id == 0:
            root = d.sha256d(d.preimage(self.network, self.wallet.script_type, self.wallet.hash160, en1, en2))
        else:
            root = d.token_merkle_root(token_id, self.network, self.wallet.script_type, self.wallet.hash160, en1, en2)

        prev_internal = bytes.fromhex(anchor_hash)[::-1]
        hdr = d.header(version, prev_internal, root, ntime, bits, nonce)
        h = d.work_hash(hdr)
        work_hash_hex = d.sha256d(hdr)[::-1].hex()

        full_target = int(meta["full_target"])
        expected_bits = int(meta["bits"])
        if bits != expected_bits:
            raise ValueError(f"Stale or invalid bits (expected {expected_bits:08x}, got {bits:08x})")
        if h > share_target and h > full_target:
            raise ValueError("Share does not meet share difficulty target")

        reward = int(meta["reward"])
        credit = compute_pps_credit(reward, full_target, share_target, self.fee_bps)
        is_solution = h <= full_target
        sol_payload = None
        if is_solution:
            if token_id == 0:
                op = d.op_return(d.claim_section(1, version, anchor_height, ntime, en1, en2, nonce))
            else:
                op = d.op_return(d.token_claim_section(token_id, 1, version, anchor_height, ntime, en1, en2, nonce))
            sol_payload = {
                "token_id": token_id,
                "ticker": str(meta["ticker"]),
                "address": self.wallet.address,
                "anchor_height": anchor_height,
                "anchor_hash": anchor_hash.lower(),
                "version": f"{version:08x}",
                "time": ntime,
                "en1": en1.hex(),
                "en2": en2.hex(),
                "nonce": nonce,
                "bits": f"{bits:08x}",
                "work_hash": work_hash_hex,
                "op_return_hex": op.hex(),
                "payout_script_hex": self.wallet.script_pubkey().hex(),
            }

        accepted, pending, earned, shares = self.store.record_share(
            work_hash=work_hash_hex,
            address=address,
            token_id=token_id,
            ticker=str(meta["ticker"]),
            divisibility=int(meta.get("divisibility", 8)),
            anchor_height=anchor_height,
            share_target=share_target,
            full_target=full_target,
            reward=reward,
            credit=credit,
            is_solution=is_solution,
            source=source,
            solution_payload=sol_payload,
            claim_by_height=anchor_height + window,
        )
        if not accepted:
            raise ValueError("Duplicate share")
        return {
            "accepted": True,
            "workHash": work_hash_hex,
            "tokenId": token_id,
            "ticker": str(meta["ticker"]),
            "divisibility": int(meta.get("divisibility", 8)),
            "credit": str(credit),
            "pendingBalance": str(pending),
            "totalEarned": str(earned),
            "shares": shares,
            "hitBlock": is_solution,
        }

    # ---------- Pool UTXO lookup, auto-claim, and on-chain EDICT payouts ----------

    def _prune_spent(self) -> None:
        cutoff = time.monotonic() - 1800.0
        stale = [k for k, ts in self._spent_outpoints.items() if ts < cutoff]
        for k in stale:
            self._spent_outpoints.pop(k, None)

    def _mark_spent(self, utxos: list[dict]) -> None:
        now_m = time.monotonic()
        for u in utxos:
            self._spent_outpoints[f"{u['txid']}:{u['vout']}"] = now_m

    @staticmethod
    def _estimate_fee(num_inputs: int, num_outputs: int, op_return_len: int) -> int:
        # Dogecoin Core default min relay fee is 0.01 DOGE / kB (1,000,000 koinu / kB).
        est_bytes = 10 + 148 * num_inputs + 34 * num_outputs + (op_return_len + 12)
        return max(DEFAULT_FEE_KOINU, ((est_bytes + 999) // 1000) * 1_000_000 + 200_000)

    def _pool_utxos(self) -> tuple[list[dict], dict[int, list[dict]]]:
        """Return (plain_doge_utxos, token_utxos_by_id) for the pool hot wallet via TDE.

        Fails closed if the DogePoW asset lookup fails so we NEVER accidentally spend a WORK or
        deployed-token UTXO as a plain DOGE fee input.
        """
        self._prune_spent()
        plain: list[dict] = []
        by_tok: dict[int, list[dict]] = {}
        assets = self.tde.get(f"/wallet/{self.wallet.address}/spendable-utxos?limit=200")
        utxo_list = assets if isinstance(assets, list) else assets.get("utxos") or assets.get("list") or []
        dp = self.tde.get(f"/dogepow/address/{self.wallet.address}")
        if not isinstance(dp, dict):
            raise RuntimeError("Invalid DogePoW balance response from indexer")

        outpoint_tokens: dict[str, set[int]] = {}
        asset_outpoints: set[str] = set()
        # WORK coins
        for c in (dp.get("coins") or []):
            op = c.get("outpoint") or (f"{c['txid']}:{c['vout']}" if "txid" in c else None)
            if not op:
                continue
            txid, vout_s = op.split(":")
            amt = int(c.get("amount", 0))
            if amt > 0:
                asset_outpoints.add(op)
                outpoint_tokens.setdefault(op, set()).add(0)
                if op not in self._spent_outpoints:
                    by_tok.setdefault(0, []).append({"txid": txid, "vout": int(vout_s), "amount": amt, "satoshis": int(c.get("coinValue", DUST_KOINU)), "outpoint": op})
        # Deployed token coins
        for t in (dp.get("tokens") or []):
            tid = int(t.get("id", 0))
            if tid <= 0:
                continue
            for c in (t.get("coins") or []):
                op = c.get("outpoint") or (f"{c['txid']}:{c['vout']}" if "txid" in c else None)
                if not op:
                    continue
                txid, vout_s = op.split(":")
                amt = int(c.get("amount", 0))
                if amt > 0:
                    asset_outpoints.add(op)
                    outpoint_tokens.setdefault(op, set()).add(tid)
                    if op not in self._spent_outpoints:
                        by_tok.setdefault(tid, []).append({"txid": txid, "vout": int(vout_s), "amount": amt, "satoshis": int(c.get("coinValue", DUST_KOINU)), "outpoint": op})
        # Tag multi-asset UTXOs and sort single-asset UTXOs first
        for tid, lst in by_tok.items():
            for u in lst:
                u["has_other_token"] = len(outpoint_tokens.get(u["outpoint"], set()) - {tid}) > 0
            lst.sort(key=lambda x: (1 if x["has_other_token"] else 0, -x["amount"]))

        for u in utxo_list:
            txid = u.get("txid")
            vout = u.get("vout")
            sats = int(u.get("satoshis") or u.get("value") or 0)
            if not txid or vout is None or sats <= 0:
                continue
            op = f"{txid}:{vout}"
            has_other = any(u.get(k) for k in ("inscriptions", "dunes", "drc20", "dalkanes", "datomicals", "bones", "work"))
            if op in asset_outpoints or op in self._spent_outpoints or has_other:
                continue
            plain.append({"txid": txid, "vout": int(vout), "satoshis": sats, "outpoint": op})
        plain.sort(key=lambda x: x["satoshis"], reverse=True)
        return plain, by_tok

    def auto_claim_queued_solutions(self) -> int:
        """Attempt to claim queued pool full-difficulty solutions using the pool hot wallet."""
        if not self.node_call:
            return 0
        tip = self.get_tip() if self.get_tip else None
        tip_height = int(tip["height"]) if tip else 0
        queued = self.store.list_queued_solutions(limit=10)
        if not queued:
            return 0
        try:
            plain, _ = self._pool_utxos()
        except Exception:
            return 0
        claimed = 0
        spk = self.wallet.script_pubkey()
        for sol in queued:
            if tip_height and tip_height >= sol["claim_by_height"]:
                self.store.mark_solution(sol["id"], "expired", error="Anchor window expired before claim")
                continue
            op_ret = bytes.fromhex(sol["payload"]["op_return_hex"])
            selected: list[dict] = []
            total_in = 0
            fee = DEFAULT_FEE_KOINU
            for u in plain:
                selected.append(u)
                total_in += u["satoshis"]
                fee = self._estimate_fee(len(selected), 2, len(op_ret))
                if total_in >= DUST_KOINU + fee:
                    break
            if total_in < DUST_KOINU + fee:
                self.store.mark_solution(
                    sol["id"],
                    "queued",
                    error=f"Pool wallet {self.wallet.address} needs DOGE funding to pay claim tx fees",
                )
                break
            outputs: list[tuple[int, bytes]] = [(0, op_ret), (DUST_KOINU, spk)]
            change = total_in - DUST_KOINU - fee
            if change >= DUST_KOINU:
                outputs.append((change, spk))
            inputs = [(u["txid"], u["vout"], spk) for u in selected]
            raw_tx = self.wallet.sign_tx(inputs, outputs)
            try:
                txid = self.node_call("sendrawtransaction", raw_tx.hex())
                self.store.mark_solution(sol["id"], "claimed", claim_txid=txid)
                self._mark_spent(selected)
                for u in selected:
                    plain.remove(u)
                claimed += 1
            except Exception as ex:
                self.store.mark_solution(sol["id"], "queued", error=str(ex)[:200])
                break
        return claimed

    async def withdraw(self, address: str, token_id: int, requested_amount: int | None = None) -> dict:
        """Atomically debit PPS balance and send an on-chain EDICT / TOKEN_EDICT payout to address."""
        st, h160 = decode_address(address, self.network)
        meta = self._token_meta(token_id)
        div = int(meta.get("divisibility", 8)) if meta else 8
        per_claim = int(meta.get("per_claim", 0)) if meta else 0
        min_payout = min_payout_for_token(token_id, div, per_claim)

        async with self._payout_lock:
            payout_id, amount, ticker, divisibility = self.store.begin_withdrawal(
                address, token_id, min_payout, requested_amount
            )
            try:
                if not self.node_call:
                    raise RuntimeError("Dogecoin node RPC is not connected for broadcasting payouts.")
                plain, by_tok = await asyncio.to_thread(self._pool_utxos)
                tok_utxos = by_tok.get(token_id, [])
                sel_tok: list[dict] = []
                tok_in = 0
                tok_sats = 0
                for u in tok_utxos:
                    sel_tok.append(u)
                    tok_in += u["amount"]
                    tok_sats += u["satoshis"]
                    if tok_in >= amount:
                        break
                if tok_in < amount:
                    raise RuntimeError(
                        f"Pool wallet is waiting for claimed {ticker} blocks to confirm before paying out "
                        f"(available: {tok_in / (10 ** divisibility):g} {ticker})."
                    )
                tok_change = tok_in - amount
                has_other_asset = any(u.get("has_other_token") for u in sel_tok)
                need_pool_change_out = tok_change > 0 or has_other_asset
                sections = [
                    edict_section(1, amount) if token_id == 0 else d.token_edict_section(token_id, 1, amount)
                ]
                if need_pool_change_out:
                    sections.append(pointer_section(2))
                op_ret = d.op_return(*sections)

                sel_doge: list[dict] = []
                doge_in = tok_sats
                out_cnt = 2 if need_pool_change_out else 1
                fee = self._estimate_fee(len(sel_tok), out_cnt, len(op_ret))
                need_outputs_sats = DUST_KOINU + (DUST_KOINU if need_pool_change_out else 0) + fee
                for u in plain:
                    if doge_in >= need_outputs_sats:
                        break
                    sel_doge.append(u)
                    doge_in += u["satoshis"]
                    fee = self._estimate_fee(len(sel_tok) + len(sel_doge), out_cnt + 1, len(op_ret))
                    need_outputs_sats = DUST_KOINU + (DUST_KOINU if need_pool_change_out else 0) + fee
                if doge_in < need_outputs_sats:
                    raise RuntimeError(
                        f"Pool wallet ({self.wallet.address}) needs a small amount of DOGE to cover network transaction fees."
                    )

                pool_spk = self.wallet.script_pubkey()
                dest_spk = payout_script(st, h160)
                outputs: list[tuple[int, bytes]] = [(0, op_ret), (DUST_KOINU, dest_spk)]
                doge_change = doge_in - DUST_KOINU - fee
                if need_pool_change_out or doge_change >= DUST_KOINU:
                    outputs.append((max(DUST_KOINU, doge_change), pool_spk))

                inputs = [(u["txid"], u["vout"], pool_spk) for u in sel_tok + sel_doge]
                raw_tx = self.wallet.sign_tx(inputs, outputs)
                txid = await asyncio.to_thread(self.node_call, "sendrawtransaction", raw_tx.hex())
                self._mark_spent(sel_tok + sel_doge)
                self.store.complete_withdrawal(payout_id, txid)
                return {
                    "ok": True,
                    "payoutId": payout_id,
                    "txid": txid,
                    "address": address,
                    "tokenId": token_id,
                    "ticker": ticker,
                    "amount": str(amount),
                    "divisibility": divisibility,
                }
            except Exception as ex:
                self.store.rollback_withdrawal(payout_id, address, token_id, amount, str(ex))
                raise

    def public_stats(self) -> dict:
        tip = self.get_tip() if self.get_tip else None
        height = int(tip["height"]) if tip else 0
        st = self.store.stats()
        return {
            "enabled": True,
            "feePercent": self.fee_bps / 100.0,
            "feeBps": self.fee_bps,
            "poolAddress": self.wallet.address,
            "network": self.network,
            "launch": self.launch_height,
            "launched": height >= self.launch_height,
            "tipHeight": height,
            "minPayoutWork": str(min_payout_for_token(0, 8)),
            **st,
        }

    def miner_info(self, address: str) -> dict:
        decode_address(address, self.network)
        s = self.store.miner_summary(address, self._token_meta)
        return {
            "address": address,
            "feePercent": self.fee_bps / 100.0,
            "poolAddress": self.wallet.address,
            "minPayoutWork": str(min_payout_for_token(0, 8)),
            **s,
        }


# ---------- Minimal local async HTTP/1.1 JSON server (zero external deps) ----------

async def _read_http_request(reader: asyncio.StreamReader) -> tuple[str, str, dict[str, str], bytes] | None:
    try:
        header_bytes = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=15)
    except Exception:
        return None
    head = header_bytes.decode("latin-1", errors="replace").split("\r\n")
    if not head or len(head[0].split(" ")) < 2:
        return None
    method, target = head[0].split(" ", 2)[:2]
    headers: dict[str, str] = {}
    for line in head[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            headers[k.strip().lower()] = v.strip()
    length = int(headers.get("content-length", "0") or "0")
    if length > 262_144:
        return None
    body = await asyncio.wait_for(reader.readexactly(length), timeout=15) if length > 0 else b""
    return method.upper(), target, headers, body


def _http_response(status: int, reason: str, payload: Any) -> bytes:
    raw = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    hdr = (
        f"HTTP/1.1 {status} {reason}\r\n"
        f"Content-Type: application/json; charset=utf-8\r\n"
        f"Content-Length: {len(raw)}\r\n"
        f"Cache-Control: no-store\r\n"
        f"Connection: close\r\n\r\n"
    ).encode("ascii")
    return hdr + raw


async def start_pps_http_server(
    engine: PpsEngine,
    bind: str,
    port: int,
    get_block_info: Callable[[int], dict | None] | None = None,
    on_solution_found: Callable[[], None] | None = None,
) -> asyncio.AbstractServer:
    async def handle_client(reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
        try:
            req = await _read_http_request(reader)
            if not req:
                writer.write(_http_response(400, "Bad Request", {"error": "Malformed HTTP request"}))
                await writer.drain()
                return
            method, target, _, body = req
            parsed = urllib.parse.urlsplit(target)
            path = parsed.path.rstrip("/") or "/"
            qs = urllib.parse.parse_qs(parsed.query)

            if method == "GET" and path == "/pps/stats":
                writer.write(_http_response(200, "OK", engine.public_stats()))
            elif method == "GET" and path == "/pps/job":
                tok_q = (qs.get("token") or ["0"])[0].strip()
                addr_q = (qs.get("address") or [""])[0].strip() or None
                dev_q = (qs.get("device") or ["cpu"])[0].strip().lower()
                tok_ref: int | str = int(tok_q) if tok_q.isdigit() else tok_q
                try:
                    job = engine.make_browser_job(tok_ref, miner_address=addr_q, device=dev_q)
                    writer.write(_http_response(200, "OK", job))
                except ValueError as e:
                    writer.write(_http_response(400, "Bad Request", {"error": str(e)}))
                except Exception as e:
                    writer.write(_http_response(503, "Service Unavailable", {"error": str(e)}))
            elif method == "POST" and path == "/pps/share":
                try:
                    data = json.loads(body.decode("utf-8"))
                    addr = str(data["address"]).strip()
                    token_id = int(data.get("tokenId", 0))
                    anchor_height = int(data["anchorHeight"])
                    anchor_hash = str(data["anchorHash"]).strip().lower()
                    version = int(data["version"], 16) if isinstance(data["version"], str) else int(data["version"])
                    ntime = int(data["time"])
                    en1 = bytes.fromhex(str(data["en1"]))
                    en2 = bytes.fromhex(str(data["en2"]))
                    nonce = int(data["nonce"])
                    bits = int(data["bits"], 16) if isinstance(data["bits"], str) else int(data["bits"])
                    dev_q = str(data.get("device") or "cpu").lower()
                    # Verify anchor block hash & time from chain (fail closed when node lookup is configured)
                    if get_block_info is not None:
                        blk = get_block_info(anchor_height)
                        if not blk:
                            raise ValueError("Could not verify anchor block on chain")
                        if str(blk["hash"]).lower() != anchor_hash:
                            raise ValueError("Anchor hash does not match chain")
                        anchor_time = int(blk["time"])
                    else:
                        anchor_time = int(data.get("anchorTime", ntime))
                    meta = engine._token_meta(token_id)
                    if not meta:
                        raise ValueError(f"Unknown token_id {token_id}")
                    max_target = ref.PARAMS.get(engine.network, ref.PARAMS["mainnet"])["max_target"]
                    share_target = browser_share_target(int(meta["full_target"]), int(meta["reward"]), device=dev_q, max_target=max_target)
                    res = engine.verify_and_record_share(
                        address=addr,
                        token_id=token_id,
                        anchor_height=anchor_height,
                        anchor_hash=anchor_hash,
                        anchor_time=anchor_time,
                        version=version,
                        ntime=ntime,
                        en1=en1,
                        en2=en2,
                        nonce=nonce,
                        bits=bits,
                        share_target=share_target,
                        source="browser",
                    )
                    if res.get("hitBlock") and on_solution_found is not None:
                        on_solution_found()
                    writer.write(_http_response(200, "OK", res))
                except ValueError as e:
                    writer.write(_http_response(400, "Bad Request", {"accepted": False, "error": str(e)}))
                except Exception as e:
                    writer.write(_http_response(400, "Bad Request", {"accepted": False, "error": str(e)}))
            elif method == "GET" and path.startswith("/pps/miner/"):
                addr = urllib.parse.unquote(path[len("/pps/miner/"):]).strip()
                try:
                    writer.write(_http_response(200, "OK", engine.miner_info(addr)))
                except ValueError as e:
                    writer.write(_http_response(400, "Bad Request", {"error": str(e)}))
            elif method == "POST" and path == "/pps/withdraw":
                try:
                    data = json.loads(body.decode("utf-8"))
                    addr = str(data["address"]).strip()
                    token_id = int(data.get("tokenId", 0))
                    req_amt = int(data["amount"]) if data.get("amount") not in (None, "") else None
                    res = await engine.withdraw(addr, token_id, requested_amount=req_amt)
                    writer.write(_http_response(200, "OK", res))
                except ValueError as e:
                    writer.write(_http_response(400, "Bad Request", {"ok": False, "error": str(e)}))
                except RuntimeError as e:
                    writer.write(_http_response(409, "Conflict", {"ok": False, "error": str(e)}))
                except Exception as e:
                    writer.write(_http_response(500, "Internal Server Error", {"ok": False, "error": str(e)}))
            else:
                writer.write(_http_response(404, "Not Found", {"error": "Not found"}))
            await writer.drain()
        finally:
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass

    return await asyncio.start_server(handle_client, bind, port)
