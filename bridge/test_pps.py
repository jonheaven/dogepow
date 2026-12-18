"""Unit and integration tests for DogePoW Pay-Per-Share (bridge/pps.py)."""
from __future__ import annotations

import asyncio
import json
import os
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

    def test_withdrawal_threshold_rollback_and_success(self):
        broadcasted = []

        class FakeTde:
            def __init__(self, mode):
                self.mode = mode
            def get(self, path, timeout=8.0):
                if self.mode == "empty":
                    return [] if "utxos" in path else {}
                if "utxos" in path:
                    return [{"txid": "11" * 32, "vout": 0, "satoshis": 50_000_000}]
                return {
                    "coins": [{"outpoint": "22" * 32 + ":1", "amount": str(500 * 10**8), "coinValue": 1_000_000}],
                    "tokens": [{"id": 7, "coins": [{"outpoint": "33" * 32 + ":1", "amount": str(10_000 * 10**4), "coinValue": 1_000_000}]}],
                }

        def fake_node(method, *params):
            if method == "sendrawtransaction":
                broadcasted.append(params[0])
                return "ff" * 32
            raise RuntimeError("unexpected rpc")

        # Start with empty TDE (unfunded wallet)
        tde = FakeTde("empty")
        eng = self._make_engine(node_call=fake_node, tde_client=tde)

        # Credit small balance below 1 WORK threshold (0.5 WORK)
        eng.store.record_share(
            work_hash="01" * 32, address=self.miner_addr, token_id=0, ticker="WORK", divisibility=8,
            anchor_height=self.anchor_height, share_target=self.work_share_target,
            full_target=self.work_full_target, reward=100 * 10**8, credit=50_000_000,
            is_solution=False, source="browser",
        )
        with self.assertRaisesRegex(ValueError, "Minimum withdrawal"):
            asyncio.run(eng.withdraw(self.miner_addr, 0))

        # Credit 15 WORK (above 1 WORK min payout) -> total 15.5 WORK
        eng.store.record_share(
            work_hash="02" * 32, address=self.miner_addr, token_id=0, ticker="WORK", divisibility=8,
            anchor_height=self.anchor_height, share_target=self.work_share_target,
            full_target=self.work_full_target, reward=100 * 10**8, credit=15 * 10**8,
            is_solution=False, source="browser",
        )
        # Unfunded pool wallet -> fails cleanly & rolls back pending balance!
        with self.assertRaisesRegex(RuntimeError, "waiting for claimed WORK"):
            asyncio.run(eng.withdraw(self.miner_addr, 0))
        info = eng.miner_info(self.miner_addr)
        self.assertEqual(int(info["balances"][0]["pending"]), 15 * 10**8 + 50_000_000)
        self.assertEqual(int(info["balances"][0]["paid"]), 0)
        self.assertEqual(info["recentPayouts"][0]["status"], "failed")

        # Now fund pool wallet in fake TDE -> succeeds!
        tde.mode = "funded"
        out = asyncio.run(eng.withdraw(self.miner_addr, 0))
        self.assertTrue(out["ok"])
        self.assertEqual(out["txid"], "ff" * 32)
        self.assertEqual(int(out["amount"]), 15 * 10**8 + 50_000_000)
        self.assertEqual(len(broadcasted), 1)
        info2 = eng.miner_info(self.miner_addr)
        self.assertEqual(int(info2["balances"][0]["pending"]), 0)
        self.assertEqual(int(info2["balances"][0]["paid"]), 15 * 10**8 + 50_000_000)
        self.assertEqual(info2["recentPayouts"][0]["status"], "sent")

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
