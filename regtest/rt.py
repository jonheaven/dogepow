"""RPC helper for the private regtest node (its credentials stay in data/dogecoin.conf)."""
import base64, json, os, sys, urllib.request
CONF = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data", "dogecoin.conf")
_c = dict(l.strip().split("=", 1) for l in open(CONF) if "=" in l)
def rpc(method, *params):
    r = urllib.request.Request(f"http://127.0.0.1:{_c.get('rpcport', '18332')}", data=json.dumps({"id": 1, "method": method, "params": list(params)}).encode())
    r.add_header("Authorization", "Basic " + base64.b64encode(f"{_c['rpcuser']}:{_c['rpcpassword']}".encode()).decode())
    try:
        out = json.load(urllib.request.urlopen(r, timeout=60))
    except urllib.error.HTTPError as e:
        out = json.load(e)
    if out.get("error"): raise RuntimeError(out["error"])
    return out["result"]
if __name__ == "__main__":
    print(json.dumps(rpc(sys.argv[1], *[json.loads(a) if a[:1] in "[{0123456789tf" else a for a in sys.argv[2:]]), indent=1))
