"""Adversarial DogePoW run on the private regtest node: hand-built transactions that each try to break
one rule, with the outcome the spec requires for each. The reference indexer must give exactly those
outcomes; export_fixture.py then lets the Rust indexer replay the same chain.

  python adversarial.py            (prints the launch height for export_fixture.py)
"""
import hashlib, json, os, random, struct, sys, time
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "reference"))
import dogepow as d
import indexer as ref
from rt import rpc

COIN = 10**8
W = 10**8  # one WORK in base units
fails = []
def check(cond, what):
    print(("  ok   " if cond else "  FAIL ") + what, flush=True)
    if not cond:
        fails.append(what)

# ---------- raw transactions ----------

def ser_varint(n):
    if n < 0xFD: return bytes([n])
    if n <= 0xFFFF: return b"\xfd" + struct.pack("<H", n)
    return b"\xfe" + struct.pack("<I", n)

def raw_tx(inputs, outputs):
    """inputs: [(txid, vout)], outputs: [(sats, script_bytes)] -> unsigned legacy tx hex."""
    b = struct.pack("<i", 1) + ser_varint(len(inputs))
    for txid, vout in inputs:
        b += bytes.fromhex(txid)[::-1] + struct.pack("<I", vout) + b"\x00" + b"\xff\xff\xff\xff"
    b += ser_varint(len(outputs))
    for sats, script in outputs:
        b += struct.pack("<q", sats) + ser_varint(len(script)) + script
    return (b + b"\x00\x00\x00\x00").hex()

def send(inputs, outputs, label):
    signed = rpc("signrawtransaction", raw_tx(inputs, outputs))
    assert signed["complete"], f"{label}: could not sign"
    txid = rpc("sendrawtransaction", signed["hex"])
    return txid

def script_of(addr):
    return bytes.fromhex(rpc("validateaddress", addr)["scriptPubKey"])

def push(data: bytes) -> bytes:
    if len(data) < 0x4C: return bytes([len(data)]) + data
    return bytes([0x4C, len(data)]) + data

def opret(*sections, version=d.PROTOCOL_VERSION, pushdata1=False, raw_body=None):
    body = d.MAGIC + bytes([version]) + (raw_body if raw_body is not None else b"".join(sections))
    p = (bytes([0x4C, len(body)]) + body) if pushdata1 else push(body)
    return b"\x6a" + p

def edict(out, amount): return bytes([d.SEC_EDICT]) + d.varint(out) + d.varint(amount)
def pointer(out): return bytes([d.SEC_POINTER]) + d.varint(out)

# ---------- mining solutions ----------

NET = "regtest"
P = ref.PARAMS[NET]

def block_at(h):
    b = rpc("getblock", rpc("getblockhash", h))
    return b["hash"], b["time"]

def solve(anchor_h, script, target, *, net=NET, t_offset=0, version=d.VERSION_BASE, reject_below=None, need=None, max_tries=60_000_000):
    """A solution for `script`'s address on anchor `anchor_h` whose header carries `target` and whose work
    is at or below `need` (default: `target`) and, with reject_below, above that harder target.
    Returns the CLAIM fields except `out`."""
    pay = ref.payout_of(script)
    ahash, atime = block_at(anchor_h)
    en1, en2 = os.urandom(4), os.urandom(4)
    root = d.sha256d(d.preimage(net, pay[0], pay[1], en1, en2))
    t = atime + t_offset
    bits = d.target_to_bits(target)
    head = struct.pack("<I", version) + bytes.fromhex(ahash)[::-1] + root + struct.pack("<II", t, bits)
    for nonce in range(random.randrange(1 << 31), (1 << 32)):
        h = int.from_bytes(hashlib.sha256(hashlib.sha256(head + struct.pack("<I", nonce)).digest()).digest(), "little")
        if h <= (target if need is None else need) and (reject_below is None or h > reject_below):
            return dict(version=version, anchor=anchor_h, time=t, en1=en1, en2=en2, nonce=nonce)
        max_tries -= 1
        if not max_tries:
            raise RuntimeError("no solution found")
    raise RuntimeError("nonce space exhausted")

def claim(out, s):
    return d.claim_section(out, s["version"], s["anchor"], s["time"], s["en1"], s["en2"], s["nonce"])

# ---------- setup ----------

def mine(n=1):
    return rpc("generate", n)

A = rpc("getnewaddress"); SA = script_of(A)
B = rpc("getnewaddress"); SB = script_of(B)
pub = rpc("validateaddress", A)["pubkey"]
P2SH = rpc("addmultisigaddress", 1, [pub]); SP = script_of(P2SH)
assert ref.payout_of(SA)[0] == d.SCRIPT_P2PKH and ref.payout_of(SP)[0] == d.SCRIPT_P2SH

# funding coins (made before the launch, so they carry no WORK)
fund_txid = rpc("sendmany", "", {rpc("getnewaddress"): 5 for _ in range(110)})
mine(1)
fund_tx = rpc("getrawtransaction", fund_txid, 1)
funding = [(fund_txid, o["n"]) for o in fund_tx["vout"] if abs(o["value"] - 5) < 1e-9]
assert len(funding) == 110
def coin():
    return funding.pop()

ONE = 1 * COIN
LAUNCH = rpc("getblockcount") + 1
mine(1)  # block LAUNCH: the first anchor
print(f"launch height {LAUNCH}")
T0 = ref.rounded(P["start_target"])
expect = {}  # txid -> (label, predicate(event or None))

def ev_claim(valid, reason=None):
    def f(e):
        c = (e or {}).get("claim")
        if c is None: return False
        return c["valid"] == valid and (reason is None or c.get("reason") == reason)
    return f

def ev_malformed(word):
    return lambda e: e is not None and word in e.get("malformed", "") and "claim" not in e

# ---------- block LAUNCH+1: claims on anchor LAUNCH ----------
print("mining solutions on the launch block…", flush=True)
H1 = LAUNCH + 1
sols = [solve(LAUNCH, SA, T0) for _ in range(12)]
s_p2sh = solve(LAUNCH, SP, T0)
s_mainnet = solve(LAUNCH, SA, T0, net="mainnet")   # mined for the wrong network byte
s_forB = solve(LAUNCH, SB, T0)                      # mined for B, claimed to A
s_pd1 = solve(LAUNCH, SA, T0)
atime = block_at(LAUNCH)[1]

def claim_tx(label, s, *, out=1, outs=None, body=None, **kw):
    outputs = outs if outs is not None else [(0, opret(claim(out, s), **kw) if body is None else body), (ONE, SA), (3 * COIN, SB)]
    txid = send([coin()], outputs, label)
    return txid

# valid claims c0..c11 (their coins are used for transfers later)
claim_txids = []
for i, s in enumerate(sols):
    t = claim_tx(f"valid claim {i}", s)
    claim_txids.append(t)
    expect[t] = (f"valid claim {i}", ev_claim(True))
t = send([coin()], [(0, opret(claim(1, s_p2sh))), (ONE, SP), (3 * COIN, SB)], "p2sh"); p2sh_txid = t
expect[t] = ("P2SH payout", ev_claim(True))
t = claim_tx("pushdata1", s_pd1, pushdata1=True); pd1_txid = t
expect[t] = ("message in an OP_PUSHDATA1 push", ev_claim(True))
t = claim_tx("mainnet network byte", s_mainnet); expect[t] = ("work mined for the mainnet network byte", ev_claim(False, "work above target"))
t = claim_tx("paid to someone else", s_forB); expect[t] = ("work for B claimed to A", ev_claim(False, "work above target"))
bad = dict(sols[1]); bad["nonce"] ^= 1
t = claim_tx("wrong nonce", bad); expect[t] = ("random nonce", ev_claim(False, "work above target"))
early = dict(sols[1]); early["time"] = atime - 1
t = claim_tx("time before anchor", early); expect[t] = ("time 1 s before the anchor", ev_claim(False, "time outside the window"))
late = dict(sols[1]); late["time"] = atime + 7201
t = claim_tx("time too late", late); expect[t] = ("time 7201 s after the anchor", ev_claim(False, "time outside the window"))
badv = dict(sols[1]); badv["version"] = 0x20000001
t = claim_tx("version", badv); expect[t] = ("version outside BIP320", ev_claim(False, "version"))
pre = dict(sols[1]); pre["anchor"] = LAUNCH - 1
t = claim_tx("anchor before launch", pre); expect[t] = ("anchor before the launch", ev_claim(False, "anchor outside the window"))
fut = dict(sols[1]); fut["anchor"] = H1
t = claim_tx("anchor = own block", fut); expect[t] = ("anchor is the claim's own block", ev_claim(False, "anchor outside the window"))
t = claim_tx("payout to OP_RETURN", sols[1], out=0); expect[t] = ("payout output is the OP_RETURN", ev_claim(False, "payout output is not P2PKH or P2SH"))
t = claim_tx("out of range", sols[1], out=7); expect[t] = ("claim names output 7 of 3", ev_malformed("output index"))
t = claim_tx("two claims", None, body=opret(claim(1, sols[1]), claim(1, sols[2]))); expect[t] = ("two CLAIM sections", ev_malformed("second CLAIM"))
t = claim_tx("truncated", None, body=opret(claim(1, sols[1])[:20])); expect[t] = ("truncated CLAIM", ev_malformed("truncated CLAIM"))
t = claim_tx("unknown section", None, body=opret(claim(1, sols[1]), b"\x09")); expect[t] = ("unknown section after a claim", ev_malformed("unknown section"))
t = claim_tx("protocol v2", None, body=opret(claim(1, sols[1]), version=2)); expect[t] = ("protocol version byte 2", lambda e: e is None)
mine(1)

# ---------- block LAUNCH+2: transfers ----------
H2 = LAUNCH + 2
R = P["reward"]
t = claim_tx("same solution claimed twice", sols[0]); expect[t] = ("a solution claimed in the block before, claimed again", ev_claim(False, "solution already claimed"))
def work_in(txid, vout=1):
    return (txid, vout)
plain = lambda: (ONE, SB)
cs = list(claim_txids)
c = cs.pop(0)
t = send([work_in(c), coin()], [(0, opret(edict(2, 100 * W), pointer(3))), plain(), plain(), plain()], "edict+pointer")
expect[t] = ("edict 100 → out 2, rest by pointer → out 3", lambda e: e and e["out"] == {"2": 100 * W, "3": R - 100 * W})
c = cs.pop(0)
t = send([work_in(c), coin()], [(0, opret(edict(9, 5 * W))), plain(), plain()], "edict out of range")
expect[t] = ("edict to a missing output: malformed, all to the first plain output", lambda e: e and "output index" in e.get("malformed", "") and e["out"] == {"1": R})
t = send([work_in(p2sh_txid), coin()], [(0, opret(edict(2, 0))), plain(), plain()], "edict 0 = all")
expect[t] = ("P2SH coin spent; edict amount 0 moves everything", lambda e: e and e["out"] == {"2": R})
c = cs.pop(0)
two_push = b"\x6a" + push(d.MAGIC + bytes([1])) + push(edict(2, 5 * W))
t = send([work_in(c), coin()], [(0, two_push), plain(), plain()], "two pushes")
expect[t] = ("message split over two pushes is no message: all to the first plain output", lambda e: e and e["out"] == {"1": R} and "malformed" not in e)
c = cs.pop(0)
t = send([work_in(c), coin()], [(0, opret(raw_body=bytes([d.SEC_EDICT, 0x82, 0x00]) + d.varint(5))), plain(), plain()], "non-minimal varint")
expect[t] = ("non-minimal varint", lambda e: e and "non-minimal" in e.get("malformed", "") and e["out"] == {"1": R})
c = cs.pop(0)
t = send([work_in(c), coin()], [(0, opret(raw_body=bytes([d.SEC_EDICT]) + b"\xff" * 10 + b"\x01" + d.varint(5))), plain(), plain()], "varint 11 bytes")
expect[t] = ("varint longer than 10 bytes", lambda e: e and "longer than 10" in e.get("malformed", "") and e["out"] == {"1": R})
c = cs.pop(0)
t = send([work_in(c), coin()], [(0, opret(raw_body=bytes([d.SEC_EDICT]) + b"\xff" * 9 + b"\x7f" + d.varint(5))), plain(), plain()], "varint over 2^64")
expect[t] = ("varint above 2^64-1", lambda e: e and "2^64" in e.get("malformed", "") and e["out"] == {"1": R})
c = cs.pop(0)
t = send([work_in(c), coin()], [(0, opret()), plain(), plain()], "empty message")
expect[t] = ("empty message: everything to the first plain output", lambda e: e and e["out"] == {"1": R} and "malformed" not in e)
c = cs.pop(0)
t = send([work_in(c), coin()], [(0, b"\x6a" + push(b"hello")), (0, b"\x6a" + push(b"world"))], "only OP_RETURNs")
expect[t] = ("no plain output: everything burns", lambda e: e and e.get("burned") == R and not e["out"])
c = cs.pop(0)
t = send([work_in(c), coin()], [(0, opret(edict(1, 1 * W), pointer(2))), plain(), (0, b"\x6a" + push(b"x"))], "pointer to OP_RETURN")
expect[t] = ("pointer to an OP_RETURN burns the rest", lambda e: e and e["out"] == {"1": 1 * W} and e.get("burned") == R - 1 * W)
c = cs.pop(0)
t = send([work_in(c), coin()], [(0, opret(edict(3, 7 * W))), plain(), (0, opret(claim(1, sols[2]))), plain()], "two DPW outputs")
expect[t] = ("only the first DPW output counts: edict 7 → out 3, the second (a claim) is ignored", lambda e: e and "claim" not in e and e["out"] == {"3": 7 * W, "1": R - 7 * W})
c = cs.pop(0)
t = send([work_in(c), coin()], [(0, opret(edict(1, 5000 * W))), plain(), plain()], "edict above held")
expect[t] = ("edict for more than held moves what there is", lambda e: e and e["out"] == {"1": R})
# claim and transfer in one message, with a fresh solution on anchor LAUNCH+1
s_combo = solve(LAUNCH + 1, SA, T0)
c = cs.pop(0)
t = send([work_in(c), coin()], [(0, opret(claim(1, s_combo), edict(2, 50 * W), pointer(3))), (ONE, SA), plain(), plain()], "claim+transfer")
expect[t] = ("claim + edict + pointer: reward on out 1, 50 → out 2, rest → out 3",
             lambda e: e and e["claim"]["valid"] and e["out"] == {"1": R, "2": 50 * W, "3": R - 50 * W})
# double spending inside one block. The same solution twice: the second claim spends the first's change,
# so it is mined after it.
s_dup = solve(LAUNCH + 1, SA, T0)
dup1 = claim_tx("double claim, first", s_dup)
expect[dup1] = ("same solution twice in one block: the first counts", ev_claim(True))
dup2 = send([(dup1, 2)], [(0, opret(claim(1, s_dup))), (ONE, SA), (ONE, SB)], "double claim, second")
expect[dup2] = ("same solution twice in one block: the second is refused", ev_claim(False, "solution already claimed"))
# WORK made in this block and passed on twice in the same block: it moves, it is never copied
hop1 = send([work_in(dup1), (dup2, 2)], [(ONE, SB)], "fresh WORK spent in its own block")
expect[hop1] = ("WORK claimed and spent in the same block moves once", lambda e: e and e["in"] == R and e["out"] == {"0": R})
hop2 = send([(hop1, 0)], [(ONE // 2, SA)], "and again")
expect[hop2] = ("…and again in the same block", lambda e: e and e["in"] == R and e["out"] == {"0": R})
try:  # the node itself refuses a second spend of the same coin
    send([work_in(dup1), coin()], [(ONE, SA)], "spend the claim coin again")
    check(False, "the node refuses a second spend of a WORK coin")
except Exception:
    check(True, "the node refuses a second spend of a WORK coin")
mine(1)

# ---------- the per-block cap: 21 claims in one block, then the voided one again ----------
cap_anchor = rpc("getblockcount")
print("mining 21 solutions for the per-block cap…", flush=True)
cap_sols = [solve(cap_anchor, SA, T0) for _ in range(21)]
cap_txids = [claim_tx(f"cap {i}", s) for i, s in enumerate(cap_sols)]
mine(1)
cap_height = rpc("getblockcount")
ixc = ref.Indexer(NET, LAUNCH, ref.anchor_lookup_from(rpc)); ref.sync(ixc, rpc)
cap_by_tx = {e["txid"]: e for e in ixc.events if "txid" in e}
cap_events = [cap_by_tx[t] for t in cap_txids if t in cap_by_tx]
valid_cap = [e for e in cap_events if e["claim"]["valid"]]
void_cap = [e for e in cap_events if not e["claim"]["valid"]]
check(len(cap_events) == 21 and len(valid_cap) == 20, "21 claims in one block: 20 count")
check(len(void_cap) == 1 and void_cap[0]["claim"]["reason"] == "block already has the maximum number of claims", "the 21st is void for the per-block cap")
# the voided solution is not used up: claim it again in the next block (its anchor is still in the window)
if void_cap:
    i = cap_txids.index(void_cap[0]["txid"])
    t = claim_tx("voided solution again", cap_sols[i])
    expect[t] = ("a solution voided by the cap can be claimed in the next block", ev_claim(True))
    mine(1)

# ---------- epoch boundary ----------
# epoch 0 is blocks LAUNCH .. LAUNCH+EPOCH-1. Run up to its last block, then claim with an anchor in
# epoch 0 inside epoch 1. The claim target is the harder of the anchor's epoch and the claim's epoch.
tip = rpc("getblockcount")
last0 = LAUNCH + P["epoch"] - 1
if tip < last0:
    mine(last0 - tip)
# after block last0 the epoch-1 target exists; it is harder (epoch 0 had far more than 20 claims)
ix_probe = ref.Indexer(NET, LAUNCH, ref.anchor_lookup_from(rpc)); ref.sync(ix_probe, rpc)
T1 = ix_probe.targets[1]
print(f"epoch targets: {T0:#x} -> {T1:#x}")
s_old_epoch = solve(last0, SA, T0, reject_below=T1)   # meets epoch 0's target but not epoch 1's
s_old_strong = solve(last0, SA, T0, need=T1)          # epoch-0 header, work that also meets epoch 1's
mine(1)                                               # first block of epoch 1
t = claim_tx("anchor in the old epoch, weak", s_old_epoch)
expect[t] = ("epoch-0 anchor claimed in harder epoch 1 with only epoch-0 strength work", ev_claim(False, "work above target"))
t = claim_tx("anchor in the old epoch, strong", s_old_strong)
expect[t] = ("epoch-0 anchor claimed in harder epoch 1 with work meeting epoch 1", ev_claim(True))
mine(1)
s_new = solve(last0 + 1, SA, T1)
t = claim_tx("anchor in the new epoch", s_new); expect[t] = ("anchor in epoch 1 meets epoch 1's target", ev_claim(True))
weak = solve(last0 + 1, SA, T0, reject_below=T1)
t = claim_tx("weak for the new epoch", weak); expect[t] = ("epoch-0 strength work on an epoch-1 anchor", ev_claim(False, "work above target"))
mine(1)

# ---------- the claim window (regtest: ANCHOR_WINDOW blocks) ----------
# Epoch 1 had only a few claims, so epoch 2 is easier. Anchors in epoch 1, claimed in epoch 2:
W_ = P["anchor_window"]
e1 = LAUNCH + P["epoch"]                        # first block of epoch 1
claim_h = e1 + W_ + 1                           # where the window claims land
tip = rpc("getblockcount")
mine(claim_h - 1 - tip)
ix_w = ref.Indexer(NET, LAUNCH, ref.anchor_lookup_from(rpc)); ref.sync(ix_w, rpc)
T_claim = ix_w.target_for_anchor(claim_h)
T_e1 = ix_w.target_for_anchor(e1)
print(f"window: claims land in {claim_h}; targets epoch 1 {T_e1:#x}, claim epoch {T_claim:#x}")
check(T_claim > T_e1, "the claim epoch is easier than epoch 1 (few claims)")
s_stale = solve(e1, SA, T_e1)                   # claim_h - e1 = W+1 blocks old
t = claim_tx("stale anchor", s_stale); expect[t] = (f"anchor {W_ + 1} blocks old", ev_claim(False, "anchor outside the window"))
s_edge = solve(e1 + 1, SA, T_e1)                # exactly W blocks old
t = claim_tx("anchor at the window edge", s_edge); expect[t] = (f"anchor exactly {W_} blocks old", ev_claim(True))
s_soft = solve(e1 + 2, SA, T_e1, need=T_claim, reject_below=T_e1)   # meets the easier claim epoch only
t = claim_tx("easier later epoch", s_soft)
expect[t] = ("an easier claim epoch does not lower an old anchor's target", ev_claim(False, "work above target"))
mine(1)

# ---------- index and check ----------
ix = ref.Indexer(NET, LAUNCH, ref.anchor_lookup_from(rpc))
ref.sync(ix, rpc)
by_tx = {e["txid"]: e for e in ix.events if "txid" in e}
print(f"\nindex: {json.dumps(ix.summary())}\n")
for txid, (label, pred) in expect.items():
    check(pred(by_tx.get(txid)), f"{label}   {json.dumps(by_tx.get(txid))[:160] if not pred(by_tx.get(txid)) else ''}")

s = ix.summary()
check(ix.balances.get(f"{hop2}:0") == R and f"{dup1}:1" not in ix.balances and f"{hop1}:0" not in ix.balances,
      "after the in-block hops only the last coin holds that WORK")
check(sum(ix.balances.values()) == s["supply"], "the coins' balances add up to the supply exactly (nothing copied, nothing lost)")
check(s["supply"] == s["minted"] - s["burned"], "supply = minted - burned")
check(s["minted"] == sum(ix.reward(n) for n in range(ix.claims)), f"minted = sum of rewards over {ix.claims} claims (halving every {P['halving']})")
json.dump({"launch": LAUNCH}, open(os.path.join(HERE, "run", "adversarial.json"), "w"))
print(f"\n{'PASS' if not fails else 'FAIL'}: {len(fails)} failed check(s); launch {LAUNCH}")
sys.exit(1 if fails else 0)
