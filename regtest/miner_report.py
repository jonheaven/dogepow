"""What a regtest mining test paid: valid claims and WORK per payout key, read by the reference indexer.

  python miner_report.py <launch height>

Addresses are shown in both forms, regtest and mainnet (the same key), so a miner tested with its
mainnet address (bridge --accept-mainnet-addresses) can find itself.
"""
import os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "reference"))
sys.path.insert(0, os.path.join(HERE, "..", "bridge"))
import indexer as ref
import bridge as br
from rt import rpc

launch = int(sys.argv[1])
ix = ref.Indexer("regtest", launch, ref.anchor_lookup_from(rpc))
ref.sync(ix, rpc)
by_key = {}
claims = {}
for txid_vout, amount in ix.balances.items():
    txid, vout = txid_vout.split(":")
    spk = bytes.fromhex(rpc("getrawtransaction", txid, 1)["vout"][int(vout)]["scriptPubKey"]["hex"])
    key = ref.payout_of(spk)
    if key:
        by_key[key] = by_key.get(key, 0) + amount
for e in ix.events:
    c = e.get("claim")
    if c and c["valid"]:
        spk = bytes.fromhex(rpc("getrawtransaction", e["txid"], 1)["vout"][c["out"]]["scriptPubKey"]["hex"])
        key = ref.payout_of(spk)
        claims[key] = claims.get(key, 0) + 1
bad = sum(1 for e in ix.events if e.get("claim") and not e["claim"]["valid"])
print(f"blocks {launch}..{ix.height}: {ix.claims} valid claims, {bad} invalid, {ix.minted / 1e8:,.8g} WORK minted (regtest, worthless)")
for key in sorted(set(by_key) | set(claims), key=lambda k: -by_key.get(k, 0)):
    st, h = key
    print(f"  {br.encode_address(st, h, 'mainnet')}  (regtest {br.encode_address(st, h, 'regtest')}): "
          f"{claims.get(key, 0)} claims, holds {by_key.get(key, 0) / 1e8:,.8g} WORK")
