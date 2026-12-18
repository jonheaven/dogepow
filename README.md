# DogePoW (WORK)

WORK is a token on Dogecoin mined with SHA-256 proof of work, so a Bitaxe or any Bitcoin ASIC can
mine it. The rules are in [SPEC.md](SPEC.md) (draft 0.1).

**Mainnet launch: block 6,504,856.** Work must be anchored to that block or a later one; nothing
found before it can be claimed.

| Folder | What it is |
| --- | --- |
| `reference/` | Python reference: header and claim encoding (`dogepow.py`), the worked example (`example.py`), and the reference indexer (`indexer.py`) |
| `bridge/` | Stratum v1 bridge (a pool front end) for Bitaxe and other miners (`bridge.py`), a CPU test miner, and a claim checker |
| `regtest/` | End-to-end test on a private regtest chain (`e2e.py`) and the fixture export for the Rust indexer's tests |
| `pool/` | How the public pool (`pool.doginals.store:3334`) is hosted: relay VPS, SSH tunnel, Windows installer |

The Rust indexer is in [thedoginalsexplorer/indexers](https://github.com/thedoginalsexplorer/indexers)
(`crates/indexer/src/dogepow`), checked event for event against `reference/indexer.py`.
[The Doginals Explorer](https://thedoginalsexplorer.com/dogepow) runs it: the `/dogepow` page, the
`/v1/dogepow` API (for example `/v1/dogepow/target/<anchor height>`), a WORK tab on address pages, and
WORK outputs left out of spendable UTXOs. The [DPAYMARKET](https://doginals.store/dogepow) wallet shows
WORK and never spends a coin carrying it as plain DOGE.

## How it works, in short

- **The work** is an 80-byte header shaped exactly like a Bitcoin block header. Its previous-block
  field is a recent Dogecoin block (the *anchor*), and its merkle root commits
  to the miner's payout address. Any SHA-256 stratum miner can work on it unchanged.
- **A solution** is a header whose double SHA-256 is at or below the target. It is claimed with an
  OP_RETURN message (`DPW` 0x01) in a Dogecoin transaction whose payout output pays the committed
  address. A valid claim mints 1,000 WORK there; the reward halves every 210,000 claims.
- **Claim from your own wallet, within about 7 days.** A claim must confirm within 10,080 blocks of its
  anchor, and the miner's own wallet pays its network fee. On the public pool, solutions are claimed
  on [DPAYMARKET](https://doginals.store/dogepow) from the wallet whose address mined them. A claim's
  work must meet the harder of its anchor's difficulty and the difficulty when it is claimed.
- **Difficulty** starts at 1,000,000 and retargets every 720 blocks (about 12 hours) toward one claim
  every 10 blocks, about one every 10 minutes like Bitcoin (at most 4× per step), so the reward halves
  about every 4 years. At most 20 claims count per block.
- **WORK lives on outputs.** A transfer message moves amounts between outputs; a spend without one
  moves it all to the first non-OP_RETURN output.

## For mining pools

Pools can run DogePoW alongside what they already do; the code here is MIT-licensed.

- **The job is ordinary stratum v1.** `bridge/bridge.py` shows the whole mapping: `mining.notify`
  carries the anchor as prevhash, a 26-byte coinb1 (`DPW` 01, network byte, script type,
  hash160), the extranonces and a 1-byte coinb2, with no merkle branches. Version rolling (BIP320)
  is allowed; ntime may be rolled within 2 hours of the anchor's time.
- **Payout is in the work.** The hash160 in coinb1 is the address the claim pays. A pool that pays
  out by shares puts *its own* address there, claims every solution itself, and then splits the
  WORK to its miners with transfer messages (one transaction can pay many outputs). A pool that
  works like this bridge puts each miner's address in their own jobs, so every solution pays the
  miner directly.
- **Claims are time-limited.** A claim must be mined within 10,080 blocks (about 7 days) of its anchor,
  and only 20 claims count per block, so spread claims over blocks. Each claim is a normal Dogecoin
  transaction (the OP_RETURN, the payout output, e.g. 0.01 DOGE, which Dogecoin Core relays, and the
  fee); anyone can pay for it, since only the committed address can receive the reward.
- **Targets** come from the index: `GET https://thedoginalsexplorer.com/v1/dogepow/target/<anchor height>`
  returns the compact bits for an anchor, or run `reference/indexer.py` against your own node.
- **Not merged mining.** A DogePoW header is not a Bitcoin block header, so hashes spent on DogePoW
  are not also spent on Bitcoin; a pool switches hash rate to it like any other coin.

## Mining with a Bitaxe through the bridge

The bridge turns the Dogecoin chain into stratum jobs. It needs a Dogecoin node (its
`dogecoin.conf` gives the bridge RPC access).

1. **Let the Bitaxe reach the bridge.** The bridge listens on 127.0.0.1 unless told otherwise. To
   accept miners, allow the port through Windows Firewall once, in an **administrator**
   PowerShell. `-Profile Any` matters: Windows often marks home Wi-Fi as a *Public* network, and a
   rule for Private networks only would silently block every miner.

   ```powershell
   New-NetFirewallRule -DisplayName "DogePoW bridge" -Direction Inbound -Protocol TCP -LocalPort 3334 -Action Allow -Profile Any
   ```

   For miners outside your home, also forward TCP 3334 on your router to this computer.

2. **Start the bridge:**

   ```powershell
   python bridge\bridge.py --conf "C:\path\to\dogecoin.conf" --bind 0.0.0.0 --port 3334
   ```

   On mainnet it follows the launch: before block 6,504,856 it hands out no work, and afterwards it
   follows the protocol difficulty through the reference indexer. `--no-launch --difficulty 0.001`
   is a test mode with frequent (unclaimable) solutions.
   Facing the internet, it refuses connections past `--max-clients` (default 2,000), drops
   connections that send nothing for `--idle-seconds` (default 600), and answers malformed requests
   with an error instead of failing.

3. **Point the Bitaxe at it** (AxeOS → Settings): stratum URL = the bridge's address, port 3334,
   user = **your Dogecoin address** (`D…` or `A…`, optionally `.workername`), password `x`.

4. **Solutions** are written to `bridge\solutions.jsonl` with the exact claim outputs, and
   `bridge\verify_claims.py` checks them independently. The public pool stops there: each miner claims
   their solutions from their own wallet on DPAYMARKET, which reads this file (`DOGEPOW_SOLUTIONS` in
   its `.env`) and checks every solution again. With `--broadcast` the bridge instead sends each
   claim from the node's wallet. On mainnet that spends real DOGE (0.01 DOGE to the payout plus the
   network fee), so it also needs `--spend-real-doge`; `--max-fee` (default 1 DOGE) caps the fee of
   any one claim.
   Claims go out from a queue: never more than `--max-claims-per-block` (default 20, the protocol's
   per-block maximum) of them waiting in the mempool at once, so none is voided by the cap; a
   solution whose anchor goes stale while it waits is dropped unsent; and once the last 24 hours of
   claims cost `--max-doge-per-day` (default 100 DOGE, 0 = no limit) the rest are dropped unsent.
   Claims are funded only from wallet coins of `--min-funding-coin` (default 5 DOGE) or more;
   smaller coins, which may carry inscriptions or tokens, are locked. Each
   drop is logged and recorded in `solutions.jsonl` with its reason. After a reorg the bridge rewinds
   its index to a checkpoint 12+ blocks back (or reads again from the launch block if the reorg is
   deeper).

## Testing on regtest

`regtest/e2e.py` runs a bridge against a private regtest node (`regtest/data/dogecoin.conf`, not
included: `regtest=1`, `server=1`, an rpcuser/rpcpassword, `rpcport=18332`), mines with the CPU test
miner, broadcasts claims (regtest coins are worthless), makes transfers, a burn and a malformed
message, and checks the reference indexer's result. `regtest/export_fixture.py <launch> <dir>` writes
the chain to a fixture, and the Rust indexer's tests replay it (in a checkout of
[thedoginalsexplorer/indexers](https://github.com/thedoginalsexplorer/indexers)):

```powershell
$env:DOGEPOW_FIXTURE = "<dir>"; cargo test -p dogeord-indexer --lib dogepow -- --include-ignored
```

`regtest/adversarial.py` builds hostile transactions by hand (wrong network byte, work stolen for
another address, bad times and versions, stale and early anchors, every kind of malformed message,
duplicate solutions, 21 claims in a block, a claim across a retarget) and checks each verdict;
`fixtures/adversarial` is that chain as a fixture, so the Rust replay above can be run on it straight
away (set `DOGEPOW_FIXTURE` to the full path of `fixtures\adversarial`). `regtest/bridge_limits.py` checks the bridge's
reorg handling, per-block cap and daily budget.
