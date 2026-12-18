"""Unit and integration tests for DogePoW Pay-Per-Share (bridge/pps.py)."""
from __future__ import annotations

import asyncio
import json
import os
import struct
import sys
import tempfile
import unittest
import urllib.error
import urllib.request

ROOT = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(ROOT, "..", "reference"))
sys.path.insert(0, ROOT)

import dogepow as d
import indexer as ref
import pps


def mine_valid_share(
    *,
    network: str,
    pool_wallet: pps.PpsWallet,
    token_id: int,
    anchor_hash: str,
    ntime: int,
    bits: int,
    share_target: int,
    en1: bytes = b"\x01\x02\x03\x04",
    en2: bytes = b"\x05\x06\x07\x08",
    version: int = d.VERSION_BASE,
) -> tuple[int, str]:
    prev_internal = bytes.fromhex(anchor_hash)[::-1]
    if token_id == 0:
        root = d.sha256d(d.preimage(network, pool_wallet.script_type, pool_wallet.hash160, en1, en2))
    else:
        root = d.token_merkle_root(token_id, network, pool_wallet.script_type, pool_wallet.hash160, en1, en2)
    for nonce in range(0, 2_000_000):
        hdr = d.header(version, prev_internal, root, ntime, bits, nonce)
        if d.work_hash(hdr) <= share_target:
            return nonce, d.sha256d(hdr)[::-1].hex()
    raise RuntimeError("Could not find share in search bound")


class TestPps(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.wallet_path = os.path.join(self.tmp.name, "pps-wallet.json")
        self.db_path = os.path.join(self.tmp.name, "pps.db")
        self.anchor_hash = "00" * 16 + "ab" * 16
        self.anchor_time = 1_766_000_000
        self.anchor_height = 6_505_010
        # Easy targets for fast deterministic tests
        self.work_full_bits = d.target_to_bits(1 << 244)
        self.work_full_target = d.bits_to_target(self.work_full_bits)
        self.work_share_target = 1 << 252  # ~1/256 chance of full hit, ~1/16 chance of share hit

        self.tok_full_bits = d.target_to_bits(1 << 246)
        self.tok_full_target = d.bits_to_target(self.tok_full_bits)
        self.tok_share_target = 1 << 253

        # Generate a second valid mainnet address for the miner
        miner_w = pps.PpsWallet(os.path.join(self.tmp.name, "miner-wallet.json"), "mainnet")
        self.miner_addr = miner_w.address
        self.miner_h160 = miner_w.hash160
        self._engines = []

    def tearDown(self):
        for e in self._engines:
            e.store.conn.close()
        self.tmp.cleanup()

    def _make_engine(self, node_call=None, tde_client=None):
        def get_tip():
            return {"height": self.anchor_height, "hash": self.anchor_hash, "time": self.anchor_time}

        def get_token_info(tok_ref):
            k = str(tok_ref).upper()
            if k in ("0", "WORK"):
                return {
                    "token_id": 0, "ticker": "WORK", "divisibility": 8,
                    "reward": 100 * 10**8, "per_claim": 100 * 10**8,
                    "full_target": self.work_full_target, "bits": self.work_full_bits,
                    "claim_work": 0, "minted_out": False,
                }
            if k in ("7", "CATS"):
                return {
                    "token_id": 7, "ticker": "CATS", "divisibility": 4,
                    "reward": 5000 * 10**4, "per_claim": 5000 * 10**4,
                    "full_target": self.tok_full_target, "bits": self.tok_full_bits,
                    "claim_work": 0, "minted_out": False,
                }
            return None

        eng = pps.PpsEngine(
            network="mainnet",
            wallet_path=self.wallet_path,
            db_path=self.db_path,
            node_call=node_call,
            get_tip=get_tip,
            get_token_info=get_token_info,
            tde_client=tde_client,
            launch_height=6_505_000,
            fee_bps=200,
        )
        self._engines.append(eng)
        return eng

    def test_exact_integer_pps_math(self):
        reward = 100 * 10**8  # 100 WORK
        full_t = 1 << 200
        # share_target = 1000 * full_target -> expected = 0.1 WORK -> 98% = 0.098 WORK = 9_800_000
        self.assertEqual(pps.compute_pps_credit(reward, full_t, full_t * 1000, 200), 9_800_000)
        # share_target == full_target -> 98 WORK
        self.assertEqual(pps.compute_pps_credit(reward, full_t, full_t, 200), 98 * 10**8)
        # share_target < full_target (harder than network) -> capped at 98% of block reward
        self.assertEqual(pps.compute_pps_credit(reward, full_t, full_t // 4, 200), 98 * 10**8)
        # zero/negative guards
        self.assertEqual(pps.compute_pps_credit(0, full_t, full_t, 200), 0)
        self.assertEqual(pps.compute_pps_credit(reward, 0, full_t, 200), 0)
        self.assertEqual(pps.compute_pps_credit(reward, full_t, 0, 200), 0)

    def test_wallet_generation_reload_and_signing(self):
        w1 = pps.PpsWallet(self.wallet_path, "mainnet")
        self.assertTrue(w1.address.startswith("D"))
        st, h160 = pps.decode_address(w1.address, "mainnet")
        self.assertEqual(st, d.SCRIPT_P2PKH)
        self.assertEqual(h160, w1.hash160)
        # Reload produces identical wallet
        w2 = pps.PpsWallet(self.wallet_path, "mainnet")
        self.assertEqual(w1.address, w2.address)
        self.assertEqual(w1.pubkey, w2.pubkey)
        # Sign a sample tx
        raw = w1.sign_tx(
            [("aa" * 32, 0, w1.script_pubkey())],
            [(0, d.op_return(pps.edict_section(1, 100))), (1_000_000, w1.script_pubkey())],
        )
        self.assertGreater(len(raw), 120)

    def test_share_verification_dedup_work_and_deployed_token(self):
        eng = self._make_engine()
        # 1. Valid $WORK share
        nonce, wh = mine_valid_share(
            network="mainnet", pool_wallet=eng.wallet, token_id=0,
            anchor_hash=self.anchor_hash, ntime=self.anchor_time + 5,
            bits=self.work_full_bits, share_target=self.work_share_target,
        )
        res = eng.verify_and_record_share(
            address=self.miner_addr, token_id=0, anchor_height=self.anchor_height,
            anchor_hash=self.anchor_hash, anchor_time=self.anchor_time,
            version=d.VERSION_BASE, ntime=self.anchor_time + 5,
            en1=b"\x01\x02\x03\x04", en2=b"\x05\x06\x07\x08", nonce=nonce,
            bits=self.work_full_bits, share_target=self.work_share_target, source="stratum",
        )
        self.assertTrue(res["accepted"])
        expected_credit = pps.compute_pps_credit(100 * 10**8, self.work_full_target, self.work_share_target, 200)
        self.assertEqual(int(res["credit"]), expected_credit)
        self.assertEqual(int(res["pendingBalance"]), expected_credit)
        self.assertEqual(res["workHash"], wh)

        # 2. Duplicate share MUST be rejected
        with self.assertRaisesRegex(ValueError, "Duplicate share"):
            eng.verify_and_record_share(
                address=self.miner_addr, token_id=0, anchor_height=self.anchor_height,
                anchor_hash=self.anchor_hash, anchor_time=self.anchor_time,
                version=d.VERSION_BASE, ntime=self.anchor_time + 5,
                en1=b"\x01\x02\x03\x04", en2=b"\x05\x06\x07\x08", nonce=nonce,
                bits=self.work_full_bits, share_target=self.work_share_target, source="stratum",
            )

        # 3. Valid deployed token (CATS, token_id=7) share
        nonce_t, _ = mine_valid_share(
            network="mainnet", pool_wallet=eng.wallet, token_id=7,
            anchor_hash=self.anchor_hash, ntime=self.anchor_time + 6,
            bits=self.tok_full_bits, share_target=self.tok_share_target,
        )
        res_t = eng.verify_and_record_share(
            address=self.miner_addr, token_id=7, anchor_height=self.anchor_height,
            anchor_hash=self.anchor_hash, anchor_time=self.anchor_time,
            version=d.VERSION_BASE, ntime=self.anchor_time + 6,
            en1=b"\x01\x02\x03\x04", en2=b"\x05\x06\x07\x08", nonce=nonce_t,
            bits=self.tok_full_bits, share_target=self.tok_share_target, source="browser",
        )
        self.assertTrue(res_t["accepted"])
        self.assertEqual(res_t["ticker"], "CATS")
        expected_tok = pps.compute_pps_credit(5000 * 10**4, self.tok_full_target, self.tok_share_target, 200)
        self.assertEqual(int(res_t["credit"]), expected_tok)

        # 4. Low-difficulty share rejected
        with self.assertRaisesRegex(ValueError, "Share does not meet"):
            eng.verify_and_record_share(
                address=self.miner_addr, token_id=0, anchor_height=self.anchor_height,
                anchor_hash=self.anchor_hash, anchor_time=self.anchor_time,
                version=d.VERSION_BASE, ntime=self.anchor_time + 5,
                en1=b"\x01\x02\x03\x04", en2=b"\x05\x06\x07\x08", nonce=nonce,
                bits=self.work_full_bits, share_target=1, source="browser",
            )

    def test_full_difficulty_solution_queuing(self):
        eng = self._make_engine()
        # Mine at full_target (1 << 244, ~4096 hashes on average)
        nonce, wh = mine_valid_share(
            network="mainnet", pool_wallet=eng.wallet, token_id=0,
            anchor_hash=self.anchor_hash, ntime=self.anchor_time + 10,
            bits=self.work_full_bits, share_target=self.work_full_target,
        )
        res = eng.verify_and_record_share(
            address=self.miner_addr, token_id=0, anchor_height=self.anchor_height,
            anchor_hash=self.anchor_hash, anchor_time=self.anchor_time,
            version=d.VERSION_BASE, ntime=self.anchor_time + 10,
            en1=b"\x01\x02\x03\x04", en2=b"\x05\x06\x07\x08", nonce=nonce,
            bits=self.work_full_bits, share_target=self.work_share_target, source="stratum",
        )
        self.assertTrue(res["hitBlock"])
        queued = eng.store.list_queued_solutions()
        self.assertEqual(len(queued), 1)
        self.assertEqual(queued[0]["work_hash"], wh)
        self.assertEqual(queued[0]["payload"]["address"], eng.wallet.address)

    @staticmethod
    def _miner_sign_psbt(psbt_hex: str, miner_wallet: pps.PpsWallet, inputs_to_sign: list[dict], sighash_byte: int = 1) -> str:
        """Simulate a Dogecoin browser wallet signing specific input indices of a BIP-174 PSBT."""
        raw = bytes.fromhex(psbt_hex)
        unsigned_tx, _ = pps.parse_psbt(raw)
        # Parse inputs and outputs from unsigned_tx
        pos = 4
        n_in, pos = pps._read_compact_size(unsigned_tx, pos)
        tx_ins = []
        for _ in range(n_in):
            txid = unsigned_tx[pos : pos + 32][::-1].hex()
            vout = struct.unpack_from("<I", unsigned_tx, pos + 32)[0]
            pos += 36
            slen, pos = pps._read_compact_size(unsigned_tx, pos)
            pos += slen + 4
            tx_ins.append((txid, vout))
        n_out, pos = pps._read_compact_size(unsigned_tx, pos)
        tx_outs = []
        for _ in range(n_out):
            val = struct.unpack_from("<Q", unsigned_tx, pos)[0]
            pos += 8
            slen, pos = pps._read_compact_size(unsigned_tx, pos)
            spk = unsigned_tx[pos : pos + slen]
            pos += slen
            tx_outs.append((val, spk))

        miner_spk = miner_wallet.script_pubkey()
        sign_indices = {int(x["index"]) for x in inputs_to_sign}
        all_ins_spk = [(t, v, miner_spk if i in sign_indices else b"") for i, (t, v) in enumerate(tx_ins)]

        # Rebuild PSBT with partial signatures on sign_indices
        parts = [b"psbt\xff", pps._psbt_kv(b"\x00", unsigned_tx), b"\x00"]
        for i in range(n_in):
            if i in sign_indices:
                sh = pps.legacy_sighash_all(all_ins_spk, tx_outs, i)
                sig = pps.sign_ecdsa_der(miner_wallet._priv_int, sh) + bytes([sighash_byte])
                parts.append(pps._psbt_kv(b"\x02" + miner_wallet.pubkey, sig))
            parts.append(b"\x00")
        parts.append(b"\x00" * n_out)
        return b"".join(parts).hex()

    def test_withdrawal_prepare_sign_finalize_and_rollback(self):
        broadcasted = []
        miner_wallet = pps.PpsWallet(os.path.join(self.tmp.name, "miner_w.json"), "mainnet")
        miner_addr = miner_wallet.address
        dummy_prev_pool = pps.build_unsigned_tx([("00" * 32, 0)], [(0, b"\x6a"), (1_000_000, b"\x76\xa9\x14" + b"\x00" * 20 + b"\x88\xac")])
        dummy_prev_miner = pps.build_unsigned_tx([("00" * 32, 0)], [(50_000_000, miner_wallet.script_pubkey())])

        class FakeTde:
            def __init__(self, mode):
                self.mode = mode
            def get(self, path, timeout=8.0):
                if miner_addr in path:
                    if "utxos" in path:
                        return [{"txid": "44" * 32, "vout": 0, "satoshis": 50_000_000}]
                    return {"coins": [], "tokens": []}
                # Pool wallet has ZERO plain DOGE! Only WORK token UTXO when funded.
                if self.mode == "empty":
                    return [] if "utxos" in path else {"coins": [], "tokens": []}
                if "utxos" in path:
                    return []  # 0 plain DOGE in pool wallet!
                return {
                    "coins": [{"outpoint": "22" * 32 + ":1", "amount": str(500 * 10**8), "coinValue": 1_000_000}],
                    "tokens": [],
                }

        def fake_node(method, *params):
            if method == "getrawtransaction":
                return dummy_prev_miner.hex() if params[0] == "44" * 32 else dummy_prev_pool.hex()
            if method == "sendrawtransaction":
                broadcasted.append(params[0])
                return "ff" * 32
            raise RuntimeError(f"unexpected rpc: {method}")

        tde = FakeTde("empty")
        eng = self._make_engine(node_call=fake_node, tde_client=tde)

        # Below 1 WORK threshold -> ValueError
        eng.store.record_share(
            work_hash="01" * 32, address=miner_addr, token_id=0, ticker="WORK", divisibility=8,
            anchor_height=self.anchor_height, share_target=self.work_share_target,
            full_target=self.work_full_target, reward=100 * 10**8, credit=50_000_000,
            is_solution=False, source="browser",
        )
        with self.assertRaisesRegex(ValueError, "Minimum withdrawal"):
            asyncio.run(eng.prepare_withdraw(miner_addr, 0))

        # Credit 15 WORK -> total 15.5 WORK
        eng.store.record_share(
            work_hash="02" * 32, address=miner_addr, token_id=0, ticker="WORK", divisibility=8,
            anchor_height=self.anchor_height, share_target=self.work_share_target,
            full_target=self.work_full_target, reward=100 * 10**8, credit=15 * 10**8,
            is_solution=False, source="browser",
        )
        # Empty pool -> fails cleanly & rolls back pending balance
        with self.assertRaises(RuntimeError):
            asyncio.run(eng.prepare_withdraw(miner_addr, 0))
        info = eng.miner_info(miner_addr)
        self.assertEqual(int(info["balances"][0]["pending"]), 15 * 10**8 + 50_000_000)

        # Fund pool with WORK only (0 plain DOGE!) -> prepare + miner sign + finalize succeeds!
        tde.mode = "funded"
        prep = asyncio.run(eng.prepare_withdraw(miner_addr, 0))
        self.assertTrue(prep["ok"])
        self.assertEqual(prep["inputsToSign"], [{"index": 1, "sighashType": 1}])
        self.assertEqual(prep["poolGasKoinu"], pps.PPS_WITHDRAW_GAS_KOINU)

        # Concurrent second withdraw must be rejected while reservation is active
        with self.assertRaises(ValueError):
            asyncio.run(eng.prepare_withdraw(miner_addr, 0))

        # Miner signs only input 1 and finalizes
        signed_psbt = self._miner_sign_psbt(prep["psbtHex"], miner_wallet, prep["inputsToSign"])
        out = asyncio.run(eng.finalize_withdraw(prep["reservationId"], signed_psbt))
        self.assertTrue(out["ok"])
        self.assertEqual(out["txid"], "ff" * 32)
        self.assertEqual(len(broadcasted), 1)
        info2 = eng.miner_info(miner_addr)
        self.assertEqual(int(info2["balances"][0]["pending"]), 0)
        self.assertEqual(int(info2["balances"][0]["paid"]), 15 * 10**8 + 50_000_000)
        self.assertEqual(info2["recentPayouts"][0]["status"], "sent")

    def test_withdraw_tampering_and_reservation_lifecycle(self):
        miner_wallet = pps.PpsWallet(os.path.join(self.tmp.name, "miner_t.json"), "mainnet")
        other_wallet = pps.PpsWallet(os.path.join(self.tmp.name, "other_t.json"), "mainnet")
        miner_addr = miner_wallet.address
        dummy_prev = pps.build_unsigned_tx([("00" * 32, 0)], [(50_000_000, miner_wallet.script_pubkey())])

        class FakeTde:
            def get(self, path, timeout=8.0):
                if miner_addr in path:
                    return [{"txid": "44" * 32, "vout": 0, "satoshis": 50_000_000}] if "utxos" in path else {"coins": [], "tokens": []}
                if "utxos" in path:
                    return []
                return {"coins": [{"outpoint": "22" * 32 + ":1", "amount": str(500 * 10**8), "coinValue": 1_000_000}], "tokens": []}

        eng = self._make_engine(
            node_call=lambda m, *a: dummy_prev.hex() if m == "getrawtransaction" else "ee" * 32,
            tde_client=FakeTde(),
        )
        eng.store.record_share(
            work_hash="09" * 32, address=miner_addr, token_id=0, ticker="WORK", divisibility=8,
            anchor_height=self.anchor_height, share_target=self.work_share_target,
            full_target=self.work_full_target, reward=100 * 10**8, credit=10 * 10**8,
            is_solution=False, source="browser",
        )
        prep = asyncio.run(eng.prepare_withdraw(miner_addr, 0))

        # 1. Tampered unsigned tx (miner drops pool gas output) -> MUST reject!
        bad_unsigned = pps.build_unsigned_tx([("22" * 32, 1), ("44" * 32, 0)], [(1_000_000, miner_wallet.script_pubkey())])
        bad_psbt = pps.build_psbt(bad_unsigned, [dummy_prev, dummy_prev]).hex()
        with self.assertRaisesRegex(ValueError, "does not match"):
            asyncio.run(eng.finalize_withdraw(prep["reservationId"], bad_psbt))

        # 2. Wrong sighash type (0x83 instead of SIGHASH_ALL 0x01) -> MUST reject!
        bad_sh = self._miner_sign_psbt(prep["psbtHex"], miner_wallet, prep["inputsToSign"], sighash_byte=0x83)
        with self.assertRaisesRegex(ValueError, "SIGHASH_ALL"):
            asyncio.run(eng.finalize_withdraw(prep["reservationId"], bad_sh))

        # 3. Signed by wrong key -> MUST reject!
        wrong_key = self._miner_sign_psbt(prep["psbtHex"], other_wallet, prep["inputsToSign"])
        with self.assertRaisesRegex(ValueError, "Missing signature"):
            asyncio.run(eng.finalize_withdraw(prep["reservationId"], wrong_key))

        # 4. Cancel releases reservation and restores pending balance immediately
        c = asyncio.run(eng.cancel_withdraw(prep["reservationId"], miner_addr))
        self.assertTrue(c["cancelled"])
        self.assertEqual(int(eng.miner_info(miner_addr)["balances"][0]["pending"]), 10 * 10**8)

        # 5. Expiry cleanup rolls back abandoned reservation
        prep2 = asyncio.run(eng.prepare_withdraw(miner_addr, 0))
        eng.store.conn.execute("UPDATE pps_withdraw_reservations SET expires_at = 1 WHERE id = ?", (prep2["reservationId"],))
        self.assertEqual(eng.cleanup_expired_reservations(), 1)
        self.assertEqual(int(eng.miner_info(miner_addr)["balances"][0]["pending"]), 10 * 10**8)

    def test_pending_claim_sponsorship_at_zero_doge(self):
        broadcasted = []
        miner_wallet = pps.PpsWallet(os.path.join(self.tmp.name, "miner_c.json"), "mainnet")
        miner_addr = miner_wallet.address
        dummy_prev = pps.build_unsigned_tx([("00" * 32, 0)], [(50_000_000, miner_wallet.script_pubkey())])

        class FakeTde:
            def get(self, path, timeout=8.0):
                if miner_addr in path:
                    return [{"txid": "55" * 32, "vout": 0, "satoshis": 50_000_000}] if "utxos" in path else {"coins": [], "tokens": []}
                return [] if "utxos" in path else {"coins": [], "tokens": []}

        def fake_node(method, *params):
            if method == "getrawtransaction":
                return dummy_prev.hex()
            if method == "sendrawtransaction":
                broadcasted.append(params[0])
                return "cc" * 32
            raise RuntimeError(f"unexpected rpc: {method}")

        eng = self._make_engine(node_call=fake_node, tde_client=FakeTde())
        nonce, _ = mine_valid_share(
            network="mainnet", pool_wallet=eng.wallet, token_id=0,
            anchor_hash=self.anchor_hash, ntime=self.anchor_time + 15,
            bits=self.work_full_bits, share_target=self.work_full_target,
        )
        eng.verify_and_record_share(
            address=miner_addr, token_id=0, anchor_height=self.anchor_height,
            anchor_hash=self.anchor_hash, anchor_time=self.anchor_time,
            version=d.VERSION_BASE, ntime=self.anchor_time + 15,
            en1=b"\x01\x02\x03\x04", en2=b"\x05\x06\x07\x08", nonce=nonce,
            bits=self.work_full_bits, share_target=self.work_share_target, source="browser",
        )
        # Pool has 0 DOGE -> auto_claim leaves it queued cleanly
        self.assertEqual(eng.auto_claim_queued_solutions(), 0)
        pc = eng.list_pending_claims()
        self.assertEqual(pc["count"], 1)

        # Miner sponsors the CLAIM tx (~0.02 DOGE)
        prep = asyncio.run(eng.prepare_pending_claim(miner_addr))
        signed = self._miner_sign_psbt(prep["psbtHex"], miner_wallet, prep["inputsToSign"])
        sub = asyncio.run(eng.submit_pending_claim(prep["prepId"], signed))
        self.assertTrue(sub["ok"])
        self.assertEqual(sub["txid"], "cc" * 32)
        self.assertEqual(len(broadcasted), 1)
        self.assertEqual(eng.list_pending_claims()["count"], 0)

    def test_http_api_endpoints(self):
        eng = self._make_engine()

        async def run_http():
            srv = await pps.start_pps_http_server(eng, "127.0.0.1", 0)
            port = srv.sockets[0].getsockname()[1]
            try:
                def get_json(path):
                    with urllib.request.urlopen(f"http://127.0.0.1:{port}{path}", timeout=5) as r:
                        return json.load(r)

                st = await asyncio.to_thread(get_json, "/pps/stats")
                self.assertTrue(st["enabled"])
                self.assertEqual(st["feePercent"], 2.0)
                self.assertEqual(st["poolAddress"], eng.wallet.address)

                job = await asyncio.to_thread(get_json, f"/pps/job?token=0&address={self.miner_addr}")
                self.assertEqual(job["tokenId"], 0)
                self.assertEqual(job["poolAddress"], eng.wallet.address)
                self.assertTrue(job["live"])

                miner = await asyncio.to_thread(get_json, f"/pps/miner/{self.miner_addr}")
                self.assertEqual(miner["address"], self.miner_addr)
                self.assertEqual(miner["balances"], [])
            finally:
                srv.close()
                await srv.wait_closed()

        asyncio.run(run_http())



    def test_security_claim_work_rejected_and_tde_fail_closed(self):
        def fee_tok_meta(ref_tok):
            if str(ref_tok) in ("9", "FEETOK"):
                return {
                    "token_id": 9, "ticker": "FEETOK", "divisibility": 8,
                    "reward": 100 * 10**8, "per_claim": 100 * 10**8,
                    "full_target": self.work_full_target, "bits": d.target_to_bits(self.work_full_target),
                    "claim_work": 10 * 10**8, "minted_out": False,
                }
            return None

        class BrokenTde:
            def get(self, path, timeout=8.0):
                if "dogepow/address" in path:
                    raise RuntimeError("indexer down")
                return [{"txid": "11" * 32, "vout": 0, "satoshis": 50_000_000}]

        eng = pps.PpsEngine(
            network="mainnet",
            wallet_path=os.path.join(self.tmp.name, "w_sec.json"),
            db_path=os.path.join(self.tmp.name, "d_sec.db"),
            get_tip=lambda: {"height": self.anchor_height, "hash": self.anchor_hash, "time": self.anchor_time},
            get_token_info=fee_tok_meta,
            tde_client=BrokenTde(),
            launch_height=100,
        )
        try:
            job = eng.make_browser_job(9)
            self.assertFalse(job["live"])
            self.assertIn("claim_work", job["reason"])
            with self.assertRaisesRegex(ValueError, "claim_work"):
                eng.verify_and_record_share(
                    address=self.miner_addr, token_id=9,
                    anchor_height=self.anchor_height, anchor_hash=self.anchor_hash, anchor_time=self.anchor_time,
                    version=d.VERSION_BASE, ntime=self.anchor_time, en1=b"\x00\x00\x00\x01", en2=b"\x00\x00\x00\x01",
                    nonce=0, bits=d.target_to_bits(self.work_full_target), share_target=self.work_share_target,
                )
            with self.assertRaises(RuntimeError):
                eng._pool_utxos()
        finally:
            eng.store.conn.close()

if __name__ == "__main__":
    unittest.main(verbosity=2)
