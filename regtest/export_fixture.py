"""Dump the regtest chain from the launch height into a fixture the Rust indexer (thedoginalsexplorer/indexers) replays,
with the reference indexer's events and final balances to compare against.

  python export_fixture.py <launch_height> <out_dir>
"""
import json, os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "reference"))
import indexer as ref
from rt import rpc

launch, out = int(sys.argv[1]), sys.argv[2]
os.makedirs(out, exist_ok=True)
tip = rpc("getblockcount")
blocks, anchors, raw = [], {}, []
for h in range(launch, tip + 1):
    b = rpc("getblock", rpc("getblockhash", h), 2)
    anchors[h] = {"hash": b["hash"], "time": b["time"]}
    raw.append(b)
    blocks.append({"height": h, "tx": [{"txid": t["txid"], "coinbase": "coinbase" in t["vin"][0],
                                        "inputs": [] if "coinbase" in t["vin"][0] else [f'{v["txid"]}:{v["vout"]}' for v in t["vin"]],
                                        "outputs": [o["scriptPubKey"]["hex"] for o in t["vout"]]} for t in b["tx"]]})
ix = ref.Indexer("regtest", launch, lambda h: (anchors[h]["hash"], anchors[h]["time"]))
for b in blocks:
    ix.apply_block({"height": b["height"], "tx": [{"txid": t["txid"], "vin": [{"coinbase": "00"}] if t["coinbase"] else [{"txid": i.split(":")[0], "vout": int(i.split(":")[1])} for i in t["inputs"]],
                                                   "vout": [{"scriptPubKey": {"hex": s}} for s in t["outputs"]]} for t in b["tx"]]})
json.dump({"launch": launch, "anchors": anchors, "blocks": blocks}, open(os.path.join(out, "chain.json"), "w"))
json.dump(raw, open(os.path.join(out, "raw_blocks.json"), "w"), default=float)
json.dump({"summary": ix.summary(), "balances": ix.balances, "events": ix.events}, open(os.path.join(out, "expected.json"), "w"))
print(json.dumps({"blocks": len(blocks), "events": len(ix.events), **ix.summary()}))
