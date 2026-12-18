"""End-to-end DogePoW run on the private regtest node: mine through the bridge, claim, index, transfer.

  python e2e.py [mine_seconds]
"""
import json, os, struct, subprocess, sys, time
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "reference"))
import dogepow as d
import indexer as ref
from rt import rpc, CONF

PY = sys.executable
SECONDS = float(sys.argv[1]) if len(sys.argv) > 1 else 260
PORT = 3335
OUT = os.path.join(HERE, "run")
os.makedirs(OUT, exist_ok=True)
SOL = os.path.join(OUT, "solutions.jsonl")
if os.path.exists(SOL):
    os.remove(SOL)
fails = []

def check(cond, what):
    print(("  ok   " if cond else "  FAIL ") + what, flush=True)
    if not cond:
        fails.append(what)

def W(x):  # WORK base units -> text
    return f"{x / 1e8:,.8f}".rstrip("0").rstrip(".")

# 1. launch a few blocks ahead, miner pays to a wallet address so the wallet can move it later
tip = rpc("getblockcount")
LAUNCH = tip + 3
rpc("generate", 2)
miner = rpc("getnewaddress")
print(f"launch height {LAUNCH}, miner address {miner}")

bridge = subprocess.Popen([PY, "-u", os.path.join(HERE, "..", "bridge", "bridge.py"), "--conf", CONF, "--rpc-url", "http://127.0.0.1:18332",
                           "--network", "regtest", "--port", str(PORT), "--launch", str(LAUNCH), "--broadcast",
                           "--share-difficulty", "0.00002", "--min-share-difficulty", "0.00001", "--solutions", SOL]
                          + os.environ.get("E2E_BRIDGE_ARGS", "").split(),
                          stdout=open(os.path.join(OUT, "bridge.log"), "w"), stderr=subprocess.STDOUT)
time.sleep(3)
rpc("generate", 1)  # block LAUNCH: the first anchor
time.sleep(3)
miner_proc = subprocess.Popen([PY, "-u", os.path.join(HERE, "..", "bridge", "test_miner.py"), "127.0.0.1", str(PORT), miner, str(SECONDS)],
                              stdout=open(os.path.join(OUT, "miner.log"), "w"), stderr=subprocess.STDOUT)
end = time.time() + SECONDS
while time.time() < end:
    time.sleep(10)
    rpc("generate", 1)
miner_proc.wait()
time.sleep(4)
rpc("generate", 1)  # confirm the last claims
time.sleep(3)
bridge.terminate()

sols = [json.loads(l) for l in open(SOL)]
sent = [s for s in sols if s.get("claim_txid")]
print(f"\nmining: {len(sols)} solutions, {len(sent)} claims broadcast, {len(sols) - len(sent)} failed to send")
print("  miner:", open(os.path.join(OUT, "miner.log")).read().strip().splitlines()[-1])

# 2. index
ix = ref.Indexer("regtest", LAUNCH, ref.anchor_lookup_from(rpc))
ref.sync(ix, rpc)
s = ix.summary()
print("\nindex:", json.dumps(s))
claims = [e for e in ix.events if "claim" in e]
valid = [e for e in claims if e["claim"]["valid"]]
print(f"  claims seen {len(claims)}, valid {len(valid)}; reasons for the rest: {sorted({e['claim'].get('reason') for e in claims if not e['claim']['valid']})}")
confirmed = {e["txid"] for e in claims}
check(all(x["claim_txid"] in confirmed for x in sent), "every broadcast claim confirmed and was read")
check(len(valid) > 0, "claims minted WORK")
check(s["supply"] == s["minted"] - s["burned"], "supply = minted - burned")
expected = sum(ix.reward(n) for n in range(ix.claims))
check(s["minted"] == expected, f"minted {W(s['minted'])} = sum of rewards incl. halvings every {ix.p['halving']} claims")
if ix.claims > ix.p["halving"]:
    check(any(e["claim"].get("amount") == ix.p["reward"] // 2 for e in valid), "halving reached: reward halved")
elif SECONDS >= 500:
    check(False, f"a long run should pass the halving at {ix.p['halving']} claims (got {ix.claims})")
# the bridge handed out no work before the launch block
blog = open(os.path.join(OUT, "bridge.log")).read()
check("waiting for the launch" in blog, "bridge waited for the launch block before handing out work")
check(all(x["anchor_height"] >= LAUNCH for x in sols), "no solution anchored before the launch block")
epochs = [e for e in ix.events if e.get("event") == "epoch"]
print("  epochs:", [(e["height"], e["claims"], e["next_bits"]) for e in epochs])
check(len(epochs) >= 1, "at least one difficulty adjustment")
# recompute every retarget independently of the indexer: T' = clamp(T * (epoch / blocks_per_claim) / max(C, 1), T/4, 4T, max)
t = ref.rounded(ix.p["start_target"])
ok_rt = True
for e in epochs:
    want = min(max(t * (ix.p["epoch"] // ix.p["blocks_per_claim"]) // max(e["claims"], 1), t // 4), t * 4, ix.p["max_target"])
    want = ref.rounded(want)
    ok_rt &= f"{d.target_to_bits(want):08x}" == e["next_bits"]
    t = want
check(ok_rt, f"all {len(epochs)} retargets match an independent recomputation")
per_block = {}
for e in valid:
    per_block[e["height"]] = per_block.get(e["height"], 0) + 1
check(max(per_block.values() or [0]) <= ix.p["max_per_block"], "no block over MAX_PER_BLOCK")
mine_coins = {op: a for op, a in ix.balances.items()}
check(all(mine_coins.get(f'{e["txid"]}:{e["claim"]["out"]}') == e["claim"]["amount"] for e in valid), "each claim's reward sits on its payout output")

# 3. transfers (explicit inputs; a plain DOGE coin pays the fee)
work = set(ix.balances)
plain = [u for u in rpc("listunspent", 1) if f'{u["txid"]}:{u["vout"]}' not in work and u["amount"] >= 10]
def send(work_op, outputs, extra_fee_coin=True):
    """outputs: list of (script_hex | address, doge). Returns txid."""
    t, v = work_op.split(":")
    ins = [{"txid": t, "vout": int(v)}]
    fee_coin = plain.pop()
    ins.append({"txid": fee_coin["txid"], "vout": fee_coin["vout"]})
    total_in = fee_coin["amount"] + 0.01
    vout_hex = []
    for o, amt in outputs:
        script = o if all(c in "0123456789abcdef" for c in o) and len(o) % 2 == 0 and not o.startswith(("m", "n")) else rpc("validateaddress", o)["scriptPubKey"]
        vout_hex.append((script, amt))
    spent = sum(a for _, a in vout_hex)
    change = round(total_in - spent - 0.01, 8)
    vout_hex.append((rpc("validateaddress", rpc("getrawchangeaddress"))["scriptPubKey"], change))
    raw = bytearray(struct.pack("<i", 1)) + bytes([len(ins)])
    for i in ins:
        raw += bytes.fromhex(i["txid"])[::-1] + struct.pack("<I", i["vout"]) + b"\x00" + b"\xff\xff\xff\xff"
    raw += bytes([len(vout_hex)])
    for script, amt in vout_hex:
        sb = bytes.fromhex(script)
        raw += struct.pack("<q", round(amt * 1e8)) + bytes([len(sb)]) + sb
    raw += b"\x00\x00\x00\x00"
    signed = rpc("signrawtransaction", raw.hex())
    assert signed["complete"], signed
    return rpc("sendrawtransaction", signed["hex"])

def msg(*sections):
    return d.op_return(*sections).hex()

coins = sorted(ix.balances.items(), key=lambda kv: kv[0])
assert len(coins) >= 4, "need four WORK coins for the transfer tests"
(c1, a1), (c2, a2), (c3, a3), (c4, a4) = coins[:4]
bob, carol = rpc("getnewaddress"), rpc("getnewaddress")
part = 10 * 10**8   # less than one claim's reward (100 WORK)
t1 = send(c1, [(msg(bytes([d.SEC_EDICT]) + d.varint(1) + d.varint(part), bytes([d.SEC_POINTER]) + d.varint(2)), 0), (bob, 0.01), (carol, 0.01)])
t2 = send(c2, [(msg(bytes([d.SEC_EDICT]) + d.varint(0) + d.varint(0)), 0), (bob, 0.01)])            # burn everything on purpose
t3 = send(c3, [(msg(b"\x0a\x01"), 0), (carol, 0.01), (bob, 0.01)])                                     # malformed: unknown section
t4 = send(c4, [(bob, 0.01), (carol, 0.01)])                                                             # no message at all
rpc("generate", 1)
ref.sync(ix, rpc)
B = ix.balances
print("\ntransfers:")
check(B.get(f"{t1}:1") == part and B.get(f"{t1}:2") == a1 - part, f"edict: {W(part)} to output 1, the rest by pointer to output 2")
check(f"{t2}:1" not in B and ix.burned >= a2, f"edict to the OP_RETURN output burns {W(a2)}")
check(B.get(f"{t3}:1") == a3 and next(e for e in ix.events if e.get("txid") == t3).get("malformed") == "unknown section 10", "malformed message burns nothing: all to the first plain output")
check(B.get(f"{t4}:0") == a4, "no message: all to the first output")
check(sum(B.values()) == ix.minted - ix.burned, "supply still = minted - burned")
for p in (c1, c2, c3, c4):
    check(p not in B, f"spent coin {p[:12]}… no longer holds WORK")
json.dump({"launch": LAUNCH, "summary": ix.summary(), "balances": ix.balances}, open(os.path.join(OUT, "state.json"), "w"), indent=1)
with open(os.path.join(OUT, "events.jsonl"), "w") as f:
    for e in ix.events:
        f.write(json.dumps(e) + "\n")
print(f"\n{'PASS' if not fails else 'FAIL'}: {len(fails)} failed check(s)")
sys.exit(1 if fails else 0)
