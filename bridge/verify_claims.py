"""Check recorded solutions the way an indexer would (SPEC §4), from the claim outputs alone plus the
node's anchor block: parse the OP_RETURN, rebuild the header, check the work and the windows."""
import json, os, struct, sys, urllib.request, base64
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "reference"))
import dogepow as d
conf, path, difficulty = sys.argv[1], sys.argv[2], float(sys.argv[3])
c = dict(l.strip().split("=", 1) for l in open(conf) if "=" in l and not l.startswith("#"))
def rpc(m, *p):
    r = urllib.request.Request("http://127.0.0.1:22555", data=json.dumps({"id": 1, "method": m, "params": list(p)}).encode())
    r.add_header("Authorization", "Basic " + base64.b64encode(f"{c['rpcuser']}:{c['rpcpassword']}".encode()).decode())
    return json.load(urllib.request.urlopen(r))["result"]
target = d.bits_to_target(d.target_to_bits(int(d.DIFF1_TARGET / difficulty)))
ok = bad = 0
for line in open(path):
    e = json.loads(line)
    op, pay = bytes.fromhex(e["claim_outputs"][0]["script"]), bytes.fromhex(e["claim_outputs"][1]["script"])
    try:
        assert op[0] == 0x6A and op[1] == len(op) - 2, "not one OP_RETURN push"
        data = op[2:]
        assert data[:4] == b"DPW\x01", "magic"
        assert data[4] == d.SEC_CLAIM and len(data) == 4 + 26, "one CLAIM section"
        out = data[5]; version, anchor_h, t = struct.unpack("<III", data[6:18]); en1, en2 = data[18:22], data[22:26]; nonce, = struct.unpack("<I", data[26:30])
        assert out == 1, "claim pays output 1"
        if pay[:3] == b"\x76\xa9\x14" and pay[23:] == b"\x88\xac" and len(pay) == 25: st, h160 = d.SCRIPT_P2PKH, pay[3:23]
        elif pay[:2] == b"\xa9\x14" and pay[22:] == b"\x87" and len(pay) == 23: st, h160 = d.SCRIPT_P2SH, pay[2:22]
        else: raise AssertionError("payout is not P2PKH/P2SH")
        blk = rpc("getblock", rpc("getblockhash", anchor_h))
        assert d.version_ok(version), "version"
        assert blk["time"] <= t <= blk["time"] + 7200, "time window"
        hdr = d.header(version, bytes.fromhex(blk["hash"])[::-1], d.sha256d(d.preimage("mainnet", st, h160, en1, en2)), t, d.target_to_bits(target), nonce)
        assert d.work_hash(hdr) <= target, "work above target"
        assert d.sha256d(hdr)[::-1].hex() == e["work_hash"], "work hash differs from the bridge's"
        ok += 1
    except AssertionError as x:
        bad += 1; print("BAD", e.get("work_hash", "")[:16], x)
print(f"{ok} valid, {bad} invalid")
