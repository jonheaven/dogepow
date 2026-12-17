"""DogePoW stratum v1 bridge (draft 0.1 of ../SPEC.md).

Point a Bitaxe or any SHA-256 stratum miner at it with a Dogecoin address as the username. Every new
Dogecoin block becomes a job anchored to it (SPEC §8); the miner's address is hashed into coinb1, so
whatever it finds can only pay that address. Shares are checked here; a share that also meets the
protocol target is a solution, written with its ready-made claim output to solutions.jsonl.

On mainnet the bridge follows the launch (block 6,504,856) and hands out no work before it: nothing
found earlier can be claimed. It records every solution; with --broadcast it also sends each claim
from the node's own wallet (createrawtransaction / fundrawtransaction / signrawtransaction), checking
the funded transaction still has the claim at output 0 and the payout at output 1. On mainnet that
spends real DOGE (0.01 to the payout plus the network fee), so it also needs --spend-real-doge, and a
claim whose fee is above --max-fee is not sent.

  python bridge.py --conf C:/path/dogecoin.conf [--bind 127.0.0.1] [--port 3334] [--difficulty 100000]
"""
import argparse, asyncio, base64, hashlib, json, os, struct, sys, time, urllib.error, urllib.request

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "reference"))
import dogepow as d  # noqa: E402
import indexer as ref  # noqa: E402

B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
# Address version bytes: (P2PKH, P2SH) per network.
VERSIONS = {"mainnet": (0x1E, 0x16), "testnet": (0x71, 0xC4), "regtest": (0x6F, 0xC4)}
KEEP_JOBS = 6  # SPEC ANCHOR_WINDOW: older anchors can no longer be claimed
ERR_JOB, ERR_DUP, ERR_LOW, ERR_AUTH = 21, 22, 23, 24


def log(*a):
    print(time.strftime("%Y-%m-%d %H:%M:%S"), *a, flush=True)


def decode_address(addr: str, network: str):
    """(script_type, hash160) of a Dogecoin address, or raise ValueError."""
    n = 0
    for c in addr:
        if c not in B58:
            raise ValueError("not base58")
        n = n * 58 + B58.index(c)
    raw = n.to_bytes(25, "big") if n.bit_length() <= 200 else b""
    if len(raw) != 25 or hashlib.sha256(hashlib.sha256(raw[:21]).digest()).digest()[:4] != raw[21:]:
        raise ValueError("bad checksum")
    p2pkh, p2sh = VERSIONS[network]
    if raw[0] == p2pkh:
        return d.SCRIPT_P2PKH, raw[1:21]
    if raw[0] == p2sh:
        return d.SCRIPT_P2SH, raw[1:21]
    raise ValueError(f"not a {network} address")


def payout_script(script_type: int, h160: bytes) -> bytes:
    if script_type == d.SCRIPT_P2PKH:
        return b"\x76\xa9\x14" + h160 + b"\x88\xac"
    return b"\xa9\x14" + h160 + b"\x87"


class Node:
    def __init__(self, conf: str, url: str | None):
        c = {}
        for line in open(conf, encoding="utf-8"):
            line = line.strip()
            if "=" in line and not line.startswith("#"):
                k, v = line.split("=", 1)
                c.setdefault(k.strip(), v.strip())
        self.url = url or f"http://127.0.0.1:{c.get('rpcport', '22555')}"
        self.auth = "Basic " + base64.b64encode(f"{c['rpcuser']}:{c['rpcpassword']}".encode()).decode()

    def call(self, method, *params):
        req = urllib.request.Request(self.url, data=json.dumps({"id": 1, "method": method, "params": list(params)}).encode())
        req.add_header("Authorization", self.auth)
        try:
            with urllib.request.urlopen(req, timeout=15) as r:
                out = json.load(r)
        except urllib.error.HTTPError as e:  # the node puts its error message in the body
            out = json.load(e)
        if out.get("error"):
            raise RuntimeError(out["error"])
        return out["result"]


class Job:
    def __init__(self, jid: str, height: int, block_hash: str, block_time: int, bits: int):
        self.id, self.height, self.time, self.bits = jid, height, block_time, bits
        self.prev_internal = bytes.fromhex(block_hash)[::-1]
        self.target = d.bits_to_target(bits)
        self.created = time.time()
        self.seen: set[bytes] = set()  # work hashes already accepted on this job

    def stratum_prevhash(self) -> str:
        # Stratum sends the internal-order hash with each 4-byte word byte-swapped.
        p = self.prev_internal
        return b"".join(p[i:i + 4][::-1] for i in range(0, 32, 4)).hex()


class Bridge:
    def __init__(self, args):
        self.args = args
        self.node = Node(args.conf, args.rpc_url)
        self.bits = int(args.target_bits, 16) if args.target_bits else d.target_to_bits(int(d.DIFF1_TARGET / args.difficulty))
        self.jobs: dict[str, Job] = {}
        self.current: Job | None = None
        self.clients: set["Client"] = set()
        self.next_en1 = int.from_bytes(os.urandom(2), "big") << 16
        self.next_job = 0
        self.stats = {"shares": 0, "solutions": 0, "rejected": 0}
        # With --launch the bridge follows the protocol's own difficulty through the reference indexer.
        self.ix = ref.Indexer(args.network, args.launch, ref.anchor_lookup_from(self.node.call)) if args.launch else None

    def new_en1(self) -> bytes:
        self.next_en1 = (self.next_en1 + 1) & 0xFFFFFFFF
        return self.next_en1.to_bytes(4, "big")

    async def watch_tip(self):
        last = None
        while True:
            try:
                tip = await asyncio.to_thread(self.node.call, "getbestblockhash")
                if tip != last:
                    b = await asyncio.to_thread(self.node.call, "getblock", tip)
                    last = tip
                    bits = self.bits
                    if self.ix and b["height"] < self.args.launch:
                        log(f"waiting for the launch: block {self.args.launch:,}, {self.args.launch - b['height']:,} to go; no work handed out before it")
                        await asyncio.sleep(self.args.poll)
                        continue
                    if self.ix:
                        await asyncio.to_thread(ref.sync, self.ix, self.node.call, b["height"])
                        t = self.ix.target_for_anchor(b["height"])
                        if t is not None:
                            bits = d.target_to_bits(t)
                    self.next_job += 1
                    job = Job(f"{self.next_job:x}", b["height"], tip, b["time"], bits)
                    self.jobs[job.id] = job
                    self.current = job
                    for old in sorted(self.jobs.values(), key=lambda j: j.height)[:-KEEP_JOBS]:
                        del self.jobs[old.id]
                    log(f"job {job.id}: anchor {job.height} {tip[:16]}... target bits {job.bits:08x}, {len(self.clients)} miner(s)")
                    for c in list(self.clients):
                        c.notify(job, clean=True)
            except Exception as e:  # keep serving the last job; the node may be busy
                log("tip check failed:", type(e).__name__, str(e)[:120])
            await asyncio.sleep(self.args.poll)

    def broadcast(self, entry: dict) -> str:
        """Send a claim from the node wallet (regtest/testnet only). Returns the txid."""
        if self.args.network == "mainnet" and not self.args.spend_real_doge:
            raise RuntimeError("broadcasting on mainnet needs --spend-real-doge")
        op = bytes.fromhex(entry["claim_outputs"][0]["script"])
        payload = op[2:] if op[1] < 0x4C else op[3:]
        outputs = {"data": payload.hex(), entry["address"]: 0.01}
        raw = self.node.call("createrawtransaction", [], outputs)
        funded = self.node.call("fundrawtransaction", raw, {"changePosition": 2})
        if float(funded.get("fee", 0)) > self.args.max_fee:
            raise RuntimeError(f"fee {funded.get('fee')} DOGE is above --max-fee {self.args.max_fee}; not sent")
        tx = self.node.call("decoderawtransaction", funded["hex"])
        vout = tx["vout"]
        if (vout[0]["scriptPubKey"]["hex"] != op.hex()
                or vout[1]["scriptPubKey"]["hex"] != entry["claim_outputs"][1]["script"]):
            raise RuntimeError("funded transaction moved the claim or payout output")
        signed = self.node.call("signrawtransaction", funded["hex"])
        if not signed.get("complete"):
            raise RuntimeError("could not sign the claim")
        txid = self.node.call("sendrawtransaction", signed["hex"])
        # The payout output now carries WORK. When the payout address is in this same wallet, keep the
        # wallet from spending it as plain DOGE to fund the next claim (that would move the WORK).
        self.node.call("lockunspent", False, [{"txid": txid, "vout": 1}])
        return txid

    def record(self, entry: dict):
        with open(self.args.solutions, "a", encoding="utf-8") as f:
            f.write(json.dumps(entry) + "\n")


class Client:
    def __init__(self, bridge: Bridge, reader, writer):
        self.b, self.r, self.w = bridge, reader, writer
        self.peer = writer.get_extra_info("peername")
        self.en1 = bridge.new_en1()
        self.mask = 0
        self.diff = bridge.args.share_difficulty
        self.payout = None  # (address, script_type, hash160)
        self.subscribed = False
        self.window = []  # share times, for vardiff

    def send(self, obj):
        self.w.write((json.dumps(obj) + "\n").encode())

    def reply(self, mid, result=None, error=None):
        self.send({"id": mid, "result": result, "error": error})

    def notify(self, job: Job, clean: bool):
        if not (self.subscribed and self.payout):
            return
        _, st, h160 = self.payout
        self.send({"id": None, "method": "mining.notify", "params": [
            job.id, job.stratum_prevhash(), d.coinb1(self.b.args.network, st, h160).hex(), d.COINB2.hex(), [],
            f"{d.VERSION_BASE:08x}", f"{job.bits:08x}", f"{job.time:08x}", clean]})

    def set_difficulty(self, diff):
        self.diff = diff
        self.send({"id": None, "method": "mining.set_difficulty", "params": [diff]})

    async def run(self):
        if len(self.b.clients) >= self.b.args.max_clients:
            log("refused a connection: already", len(self.b.clients), "miners (--max-clients)")
            self.w.close()
            return
        self.b.clients.add(self)
        log("miner connected", self.peer)
        try:
            # a miner that says nothing for --idle-seconds (no subscribe, no shares) is dropped
            while line := await asyncio.wait_for(self.r.readline(), self.b.args.idle_seconds):
                try:
                    msg = json.loads(line)
                except ValueError:
                    continue
                if not isinstance(msg, dict):
                    continue
                try:
                    self.handle(msg)
                except Exception as e:  # a malformed request gets an error reply, never a crash
                    self.reply(msg.get("id"), False, [20, f"bad request: {type(e).__name__}", None])
                await self.w.drain()
        except (ConnectionError, asyncio.IncompleteReadError, asyncio.TimeoutError, asyncio.LimitOverrunError, ValueError):
            pass
        finally:
            self.b.clients.discard(self)
            log("miner left", self.peer, self.payout[0] if self.payout else "")
            self.w.close()

    def handle(self, msg):
        mid, method, p = msg.get("id"), msg.get("method"), msg.get("params") or []
        if method == "mining.configure":
            res = {}
            if "version-rolling" in (p[0] if p else []):
                want = int((p[1] if len(p) > 1 else {}).get("version-rolling.mask", "ffffffff"), 16)
                self.mask = want & d.VERSION_ROLL_MASK
                res = {"version-rolling": True, "version-rolling.mask": f"{self.mask:08x}"}
            self.reply(mid, res)
        elif method == "mining.subscribe":
            self.subscribed = True
            self.reply(mid, [[["mining.set_difficulty", self.en1.hex()], ["mining.notify", self.en1.hex()]], self.en1.hex(), 4])
        elif method == "mining.extranonce.subscribe":
            self.reply(mid, False)
        elif method == "mining.suggest_difficulty":
            if p:
                self.diff = max(self.b.args.min_share_difficulty, float(p[0]))
            self.reply(mid, True)
        elif method == "mining.authorize":
            user = str(p[0] if p else "").split(".")[0]
            try:
                st, h160 = decode_address(user, self.b.args.network)
            except ValueError as e:
                self.reply(mid, False, [ERR_AUTH, f"username must be a Dogecoin {self.b.args.network} address ({e})", None])
                return
            self.payout = (user, st, h160)
            self.reply(mid, True)
            log("miner", self.peer, "pays to", user)
            self.set_difficulty(self.diff)
            if self.b.current:
                self.notify(self.b.current, clean=True)
        elif method == "mining.submit":
            self.submit(mid, p)
        else:
            self.reply(mid, None, [20, f"unsupported method {method}", None])

    def submit(self, mid, p):
        b = self.b
        if not self.payout or len(p) < 5:
            self.reply(mid, False, [ERR_AUTH, "not authorized", None])
            return
        _, jid, en2_hex, ntime_hex, nonce_hex = p[:5]
        job = b.jobs.get(jid)
        if not job:
            b.stats["rejected"] += 1
            self.reply(mid, False, [ERR_JOB, "job not found (stale)", None])
            return
        version = d.VERSION_BASE
        if len(p) > 5 and p[5]:
            version = (d.VERSION_BASE & ~self.mask) | (int(p[5], 16) & self.mask)
        en2, ntime, nonce = bytes.fromhex(en2_hex), int(ntime_hex, 16), int(nonce_hex, 16)
        if len(en2) != 4 or not (job.time <= ntime <= job.time + 7200) or not d.version_ok(version):
            b.stats["rejected"] += 1
            self.reply(mid, False, [20, "bad extranonce2, ntime or version", None])
            return
        _, st, h160 = self.payout
        root = d.sha256d(d.preimage(b.args.network, st, h160, self.en1, en2))
        hdr = d.header(version, job.prev_internal, root, ntime, job.bits, nonce)
        h = d.work_hash(hdr)
        key = d.sha256d(hdr)
        if key in job.seen:
            b.stats["rejected"] += 1
            self.reply(mid, False, [ERR_DUP, "duplicate share", None])
            return
        if h > int(d.DIFF1_TARGET / self.diff):
            b.stats["rejected"] += 1
            self.reply(mid, False, [ERR_LOW, "low difficulty share", None])
            return
        job.seen.add(key)
        b.stats["shares"] += 1
        self.reply(mid, True)
        self.vardiff()
        if h <= job.target:
            b.stats["solutions"] += 1
            claim = d.op_return(d.claim_section(1, version, job.height, ntime, self.en1, en2, nonce))
            entry = {
                "found": int(time.time()), "address": self.payout[0], "anchor_height": job.height,
                "anchor_hash": job.prev_internal[::-1].hex(), "version": f"{version:08x}", "time": ntime,
                "extranonce1": self.en1.hex(), "extranonce2": en2.hex(), "nonce": nonce, "bits": f"{job.bits:08x}",
                "work_hash": key[::-1].hex(), "header": hdr.hex(),
                "claim_outputs": [{"script": claim.hex(), "value": 0},
                                  {"script": payout_script(st, h160).hex(), "value": 1000000}],
                "claim_by_height": job.height + 6,
            }
            note = "recorded, not broadcast"
            if b.args.broadcast:
                try:
                    entry["claim_txid"] = b.broadcast(entry)
                    note = f"claimed in {entry['claim_txid']}"
                except Exception as e:
                    entry["claim_error"] = str(e)[:200]
                    note = f"claim failed: {entry['claim_error']}"
            b.record(entry)
            log(f"SOLUTION for {self.payout[0]} on anchor {job.height}: {key[::-1].hex()[:24]}... ({note})")

    def vardiff(self):
        now = time.time()
        self.window = [t for t in self.window if now - t < 120] + [now]
        a = self.b.args
        if len(self.window) >= 12 and now - self.window[0] > 0:
            rate = len(self.window) / (now - self.window[0])          # shares per second
            want = max(a.min_share_difficulty, self.diff * rate * a.share_seconds)
            if want > self.diff * 2 or want < self.diff / 2:
                self.set_difficulty(round(want, 8))
                self.window = []


async def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--conf", required=True, help="dogecoin.conf with rpcuser/rpcpassword")
    ap.add_argument("--rpc-url")
    ap.add_argument("--network", default="mainnet", choices=list(VERSIONS))
    ap.add_argument("--bind", default="127.0.0.1", help="0.0.0.0 to accept miners on the LAN")
    ap.add_argument("--port", type=int, default=3334)
    ap.add_argument("--difficulty", type=float, default=100000, help="protocol difficulty (SPEC START_DIFFICULTY)")
    ap.add_argument("--share-difficulty", type=float, default=1000)
    ap.add_argument("--min-share-difficulty", type=float, default=0.0001)
    ap.add_argument("--share-seconds", type=float, default=10, help="vardiff aims for one share this often")
    ap.add_argument("--poll", type=float, default=2)
    ap.add_argument("--max-clients", type=int, default=2000, help="refuse connections beyond this many miners")
    ap.add_argument("--idle-seconds", type=float, default=600, help="drop a connection that sends nothing for this long")
    ap.add_argument("--launch", type=int, help=f"follow the protocol from this launch height (mainnet default {ref.MAINNET_LAUNCH})")
    ap.add_argument("--no-launch", action="store_true", help="mainnet test mode: ignore the launch and mine at --difficulty (solutions can't be claimed)")
    ap.add_argument("--broadcast", action="store_true", help="send each claim from the node wallet")
    ap.add_argument("--spend-real-doge", action="store_true", help="allow --broadcast on mainnet (each claim spends real DOGE)")
    ap.add_argument("--max-fee", type=float, default=1.0, help="never send a claim whose network fee is above this (DOGE)")
    ap.add_argument("--target-bits", help="protocol target as compact bits (overrides --difficulty), e.g. 1f400000")
    ap.add_argument("--solutions", default=os.path.join(os.path.dirname(os.path.abspath(__file__)), "solutions.jsonl"))
    args = ap.parse_args()
    if args.network == "mainnet" and args.launch is None and not args.no_launch:
        args.launch = ref.MAINNET_LAUNCH
    if args.broadcast and args.network == "mainnet" and not args.spend_real_doge:
        ap.error("--broadcast on mainnet spends real DOGE: add --spend-real-doge to confirm")
    if args.broadcast and args.network == "mainnet" and not args.launch:
        ap.error("--broadcast on mainnet needs the launch (drop --no-launch)")
    bridge = Bridge(args)
    server = await asyncio.start_server(lambda r, w: Client(bridge, r, w).run(), args.bind, args.port)
    log(f"DogePoW bridge on {args.bind}:{args.port} ({args.network}), protocol difficulty {args.difficulty:g}; solutions -> {args.solutions}")
    async with server:
        await asyncio.gather(server.serve_forever(), bridge.watch_tip())


if __name__ == "__main__":
    asyncio.run(main())
