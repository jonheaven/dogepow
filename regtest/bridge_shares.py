"""Share checks of the stratum bridge, without a node: shares on a job are judged by the difficulty in
effect when the job was sent (a miner applies a new difficulty from its next job), and a miner can't
choose its difficulty again once it has sent a share.

  python bridge_shares.py
"""
import json, os, sys, types

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "bridge"))
sys.path.insert(0, os.path.join(HERE, "..", "reference"))
import bridge as br  # noqa: E402
import dogepow as d  # noqa: E402

fails = 0


def check(ok, what):
    global fails
    print(("  ok   " if ok else "  FAIL ") + what)
    fails += 0 if ok else 1


class W:
    def __init__(self):
        self.sent = []

    def write(self, b):
        self.sent.append(b)

    def get_extra_info(self, _):
        return ("test", 0)


args = types.SimpleNamespace(network="regtest", share_difficulty=0.00002, min_share_difficulty=0.00001, share_seconds=10, broadcast=False,
                             solutions=os.devnull)
bridge = types.SimpleNamespace(args=args, jobs={}, stats={"shares": 0, "solutions": 0, "rejected": 0}, record=lambda e: None,
                                new_en1=lambda: os.urandom(4), pool=br.PoolStats())
c = br.Client(bridge, None, W())
c.subscribed = True
addr = br.encode_address(d.SCRIPT_P2PKH, bytes(range(20)), "regtest")
c.payout = (addr, d.SCRIPT_P2PKH, bytes(range(20)))
c.stats_addr = addr
c.worker = bridge.pool.connect(addr, br.worker_name(addr + ".rig_1<script>"), c.diff)
results = []
c.reply = lambda mid, result=None, error=None: results.append((result, error))

# a hard protocol target, so no share here is a solution
job = br.Job("1", 1000, "00" * 32, 1_700_000_000, 0x1B00A7C5)
bridge.jobs[job.id] = job
c.notify(job, clean=True)


def find(diff, below=None):
    """(en2, nonce) of a share at `diff` on `job` that does NOT meet `below` (a higher difficulty)."""
    _, st, h160 = c.payout
    root = d.sha256d(d.preimage("regtest", st, h160, c.en1, b"\0\0\0\1"))
    for nonce in range(5_000_000):
        h = d.work_hash(d.header(d.VERSION_BASE, job.prev_internal, root, job.time, job.bits, nonce))
        if h <= int(d.DIFF1_TARGET / diff) and (below is None or h > int(d.DIFF1_TARGET / below)):
            return nonce
    raise SystemExit("no share found")


print("1. a share mined at the job's difficulty counts after vardiff raised it")
nonce = find(0.00002, below=0.001)
c.set_difficulty(0.001)  # raised; the miner still works on job 1 at 0.00002
results.clear()
c.submit(1, ["w", job.id, "00000001", f"{job.time:08x}", f"{nonce:08x}"])
check(results[-1][0] is True, "accepted on the job it was sent with")

print("2. on a job sent after the raise, the new difficulty applies")
job2 = br.Job("2", 1001, "11" * 32, 1_700_000_060, 0x1B00A7C5)
bridge.jobs[job2.id] = job2
c.notify(job2, clean=True)
job, saved = job2, job
nonce = find(0.00002, below=0.001)
results.clear()
c.submit(2, ["w", job2.id, "00000001", f"{job2.time:08x}", f"{nonce:08x}"])
check(results[-1][0] is False and results[-1][1][0] == br.ERR_LOW, "a share below the new difficulty is refused")

print("3. suggest_difficulty only before the first share")
c.handle({"id": 3, "method": "mining.suggest_difficulty", "params": [0.00001]})
check(c.diff == 0.001, "ignored after shares came in")
fresh = br.Client(bridge, None, W())
fresh.reply = lambda *a, **k: None
fresh.handle({"id": 4, "method": "mining.suggest_difficulty", "params": [0.00000001]})
check(fresh.diff == args.min_share_difficulty, "before any share it is taken, but never below the floor")
fresh.handle({"id": 5, "method": "mining.suggest_difficulty", "params": ["nan"]})
check(fresh.diff == args.min_share_difficulty, "NaN is ignored")

print("4. pool statistics")
snap = bridge.pool.snapshot()
m = snap["miners"].get(addr)
check(m is not None and m["accepted_24h"] == 1 and m["rejected_24h"] == 1, "the miner's accepted and rejected shares are counted")
check(m is not None and [w["name"] for w in m["workers"]] == ["rig_1script"] and m["workers"][0]["online"], "worker name kept to letters, digits, _ and -; shown online")
check(m is not None and m["hashrate_10m"] == round(0.00002 * 2 ** 32 / 60), "hashrate is accepted difficulty x 2^32 over the time mined (a minute at least)")
check(snap["pool"]["workers_online"] == 1 and snap["pool"]["miners_online"] == 1 and len(snap["pool"]["history"]) == 144, "pool totals and a day of 10-minute history")
bridge.pool.disconnect(addr, c.worker)
check(not bridge.pool.snapshot()["miners"][addr]["workers"][0]["online"], "offline after it disconnects, still listed for the day")
again = br.PoolStats()
again.load(json.loads(json.dumps(bridge.pool.state())))
check(again.snapshot()["miners"][addr]["accepted_24h"] == 1, "the day's statistics survive a restart")
check(br.worker_name("D.") == "default" and br.worker_name("D.a.b") == "ab" and len(br.worker_name("D." + "x" * 99)) == 32, "worker name edge cases")

print()
print("PASS" if not fails else "FAIL", f": {fails} failed check(s)")
sys.exit(1 if fails else 0)
