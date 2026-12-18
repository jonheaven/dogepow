"""The bridge's safety limits on the private regtest node:

  1. reorgs: the bridge's own DogePoW index, rewound from its checkpoint (shallow reorg) or read
     again from the launch block (deep reorg), must equal a fresh index of the same chain
  2. the per-block cap: never more than --max-claims-per-block of its claims waiting in the mempool;
     the rest wait for the next block and are dropped once their anchor is stale (not sent)
  3. the daily DOGE budget: claims past it are dropped, not sent

  python bridge_limits.py
"""
import json, os, subprocess, sys, time, types
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "reference"))
sys.path.insert(0, os.path.join(HERE, "..", "bridge"))
import indexer as ref
import bridge as br
from rt import rpc, CONF

PY = sys.executable
RPC_URL = "http://127.0.0.1:18332"
PORT = 3336
OUT = os.path.join(HERE, "run")
os.makedirs(OUT, exist_ok=True)
fails = []
br.log = lambda *a: print("   bridge:", *a, flush=True)


def check(cond, what):
    print(("  ok   " if cond else "  FAIL ") + what, flush=True)
    if not cond:
        fails.append(what)


def state(ix):
    return (ix.height, ix.claims, ix.minted, ix.burned, ix.epoch_claims, tuple(ix.targets), frozenset(ix.seen), tuple(sorted(ix.balances.items())))


def fresh(launch, height):
    ix = ref.Indexer("regtest", launch, ref.anchor_lookup_from(rpc))
    ref.sync(ix, rpc, height)
    return ix


# ---- 1. reorgs ------------------------------------------------------------------------------
print("1. reorgs")
launch = json.load(open(os.path.join(OUT, "adversarial.json")))["launch"]   # a chain with claims, malformed messages, an epoch
args = types.SimpleNamespace(conf=CONF, rpc_url=RPC_URL, network="regtest", launch=launch, target_bits=None, difficulty=1,
                             stats=os.path.join(HERE, "run", "limits-pool-stats.json"))
b = br.Bridge(args)
tip = rpc("getblockcount")
b.follow(tip)
check(state(b.ix) == state(fresh(launch, tip)), f"index at the tip ({tip}) equals a fresh one; {b.ix.claims} claims")
check(b.checkpoint is not None and b.checkpoint[0].height <= tip - br.CHECKPOINT_DEPTH, f"checkpoint kept at block {b.checkpoint and b.checkpoint[0].height}")

# shallow: take back the last 4 blocks, mine 6 others (the claims in them go back to the mempool and are mined again)
cut = rpc("getblockhash", tip - 3)
rpc("invalidateblock", cut)
b.follow(rpc("getblockcount"))
check(state(b.ix) == state(fresh(launch, b.ix.height)), f"after a 4-block reorg down to {b.ix.height}: equals a fresh index")
rpc("generate", 6)
t2 = rpc("getblockcount")
b.follow(t2)
check(state(b.ix) == state(fresh(launch, t2)), f"on the new branch at {t2}: equals a fresh index")
rpc("reconsiderblock", cut)        # the new branch is longer: it stays

# deep: past the checkpoint
deep = rpc("getblockhash", rpc("getblockcount") - (br.CHECKPOINT_DEPTH + 10))
rpc("invalidateblock", deep)
rpc("generate", br.CHECKPOINT_DEPTH + 14)
t3 = rpc("getblockcount")
b.follow(t3)
check(state(b.ix) == state(fresh(launch, t3)), f"after a {br.CHECKPOINT_DEPTH + 11}-block reorg (past the checkpoint), at {t3}: equals a fresh index")
rpc("reconsiderblock", deep)
check(b.ix.anchor_lookup(t3)[0] == rpc("getblockhash", t3), "anchor lookups read the new chain")


# ---- helpers for 2 and 3 --------------------------------------------------------------------
def run_bridge(extra, sol):
    if os.path.exists(sol):
        os.remove(sol)
    return subprocess.Popen([PY, "-u", os.path.join(HERE, "..", "bridge", "bridge.py"), "--conf", CONF, "--rpc-url", RPC_URL,
                             "--network", "regtest", "--port", str(PORT), "--launch", str(L), "--broadcast", "--poll", "1",
                             "--share-difficulty", "0.00002", "--min-share-difficulty", "0.00001", "--solutions", sol] + extra,
                            stdout=open(sol + ".log", "w"), stderr=subprocess.STDOUT)


def mine(seconds, addr):
    return subprocess.Popen([PY, "-u", os.path.join(HERE, "..", "bridge", "test_miner.py"), "127.0.0.1", str(PORT), addr, str(seconds)],
                            stdout=open(os.path.join(OUT, "limits-miner.log"), "w"), stderr=subprocess.STDOUT)


def ours_in_mempool(sol):
    pool = set(rpc("getrawmempool"))
    return [json.loads(l)["claim_txid"] for l in open(sol) if json.loads(l).get("claim_txid") in pool] if os.path.exists(sol) else []


def records(sol):
    return [json.loads(l) for l in open(sol)] if os.path.exists(sol) else []


# ---- 2. per-block cap -----------------------------------------------------------------------
print("\n2. per-block cap (1 claim per block)")
rpc("generate", 1)            # confirm anything left over
L = rpc("getblockcount") + 1
addr = rpc("getnewaddress")
SOL = os.path.join(OUT, "limits-cap.jsonl")
p = run_bridge(["--max-claims-per-block", "1", "--max-doge-per-day", "0"], SOL)
time.sleep(3)
rpc("generate", 1)            # block L: every solution below is anchored to it
time.sleep(3)
m = mine(150, addr)
seen_max = 0
while m.poll() is None:
    time.sleep(2)
    seen_max = max(seen_max, len(ours_in_mempool(SOL)))
check(seen_max == 1, f"while mining on one anchor, at most 1 of its claims in the mempool (saw {seen_max})")
WIN = ref.PARAMS["regtest"]["anchor_window"]
for _ in range(WIN + 2):      # blocks L+1 .. L+WIN+2: one claim each until the anchor is stale (claimable up to block L+WIN)
    rpc("generate", 1)
    time.sleep(3)
    seen_max = max(seen_max, len(ours_in_mempool(SOL)))
    if all(r.get("claim_txid") or r.get("claim_error") for r in records(SOL)) and not ours_in_mempool(SOL):
        break
rpc("generate", 1)
time.sleep(2)
p.terminate(); p.wait()
recs = records(SOL)
sent = [r for r in recs if r.get("claim_txid")]
expired = [r for r in recs if "expired" in r.get("claim_error", "")]
print(f"   {len(recs)} solutions: {len(sent)} sent, {len(expired)} dropped as stale")
check(len(recs) >= 3, "the miner found several solutions")
check(len(sent) == min(len(recs), WIN), f"one claim per block for the {WIN} blocks the anchor is claimable")
check(len(expired) == len(recs) - len(sent), "the rest were dropped (not sent) once the anchor was stale")
ix = fresh(L, rpc("getblockcount"))
valid = {e["txid"] for e in ix.events if e.get("claim", {}).get("valid")}
check(all(r["claim_txid"] in valid for r in sent), "every claim sent was valid")
check(seen_max <= 1, "never more than 1 waiting")

# ---- 3. daily budget ------------------------------------------------------------------------
print("\n3. daily budget (0.15 DOGE, fee cap 0.1)")
L = rpc("getblockcount") + 1
SOL = os.path.join(OUT, "limits-budget.jsonl")
p = run_bridge(["--max-fee", "0.1", "--max-doge-per-day", "0.15"], SOL)
time.sleep(3)
rpc("generate", 1)
time.sleep(3)
m = mine(120, addr)
while m.poll() is None:
    time.sleep(10)
    rpc("generate", 1)
time.sleep(4)
rpc("generate", 1)
time.sleep(2)
p.terminate(); p.wait()
recs = records(SOL)
sent = [r for r in recs if r.get("claim_txid")]
over = [r for r in recs if "daily budget" in r.get("claim_error", "")]
cost = sum(0.01 - rpc("gettransaction", r["claim_txid"])["fee"] for r in sent)
print(f"   {len(recs)} solutions: {len(sent)} sent costing {cost:.5f} DOGE, {len(over)} dropped for the budget")
check(len(over) > 0, "solutions past the budget were dropped")
check(cost <= 0.15, "what was sent stays inside the budget")
check(cost + 0.01 + 0.1 > 0.15, "and it stopped only when one more claim (at the fee cap) could go over")
check(all(not r.get("claim_txid") for r in recs[len(sent):]), "nothing was sent after the first drop")

print(f"\n{'PASS' if not fails else 'FAIL'}: {len(fails)} failed check(s)")
