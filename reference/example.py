"""Worked example for SPEC.md: a real Dogecoin anchor block, a dummy payout, an easy target."""
import sys, json
import dogepow as d
anchor_height = int(sys.argv[1]); anchor_hash_hex = sys.argv[2]; anchor_time = int(sys.argv[3])
anchor = bytes.fromhex(anchor_hash_hex)[::-1]            # display order -> internal order
h160 = bytes([0x11] * 20)                                # dummy P2PKH payout
en1, en2 = bytes.fromhex("00000001"), bytes.fromhex("00000000")
pre = d.preimage("mainnet", d.SCRIPT_P2PKH, h160, en1, en2)
root = d.sha256d(pre)
target = d.bits_to_target(d.target_to_bits(1 << 244))     # easy: about 1 in 4096 hashes
bits = d.target_to_bits(target)
version, time = d.VERSION_BASE, anchor_time + 60
for nonce in range(1 << 32):
    hdr = d.header(version, anchor, root, time, bits, nonce)
    if d.work_hash(hdr) <= target: break
claim = d.op_return(d.claim_section(1, version, anchor_height, time, en1, en2, nonce))
print(json.dumps({
  "anchor_height": anchor_height, "anchor_hash": anchor_hash_hex, "anchor_time": anchor_time,
  "coinb1": d.coinb1("mainnet", d.SCRIPT_P2PKH, h160).hex(), "extranonce1": en1.hex(), "extranonce2": en2.hex(), "coinb2": d.COINB2.hex(),
  "preimage": pre.hex(), "merkle_root_internal": root.hex(), "bits": f"{bits:08x}", "time": time, "nonce": nonce,
  "header": hdr.hex(), "work_hash_display": d.sha256d(hdr)[::-1].hex(), "claim_scriptPubKey": claim.hex(), "claim_bytes": len(claim) - 2}, indent=1))
