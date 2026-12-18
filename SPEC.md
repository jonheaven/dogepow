# DogePoW — mined tokens on Dogecoin (draft 0.1)

> The protocol is called **DogePoW** and its base token **WORK** (names kept for launch). Mainnet
> launches at block **6,504,856**; the parameters in §2 are the launch values.

## 1. The idea

WORK is a token on Dogecoin that can only come into existence by proof of work. Anyone with SHA-256
hardware — a Bitaxe, a Bitcoin ASIC, a GPU or a CPU — hashes for it. A valid solution is claimed in an
ordinary Dogecoin transaction, and every indexer that follows this spec credits the same reward to the
same coin. WORK then becomes the fuel of the protocol: later versions spend it to deploy and mint other
tokens (§9), the way BONE works in Bones.

Design goals:

- **Stock miners work.** The work is an 80-byte, Bitcoin-shaped header, so a miner that speaks stratum v1
  mines WORK through a stratum bridge (§8) with no firmware change. Checked against ESP-Miner
  (Bitaxe): it accepts arbitrary coinbase bytes and an arbitrary prevhash, and rolls the BIP320 version bits.
- **Solutions can't be stolen.** The payout script is hashed into the work. Copying a claim from the
  mempool only pays the original miner.
- **No precomputation.** Every solution names a recent Dogecoin block (the anchor) and expires about a week later.
- **Mistakes don't burn tokens.** A malformed message is ignored, and its tokens go to the default output (§6).
- **Everything is deterministic.** Difficulty, rewards and balances follow from the chain alone.

## 2. Parameters

| Name | Value | Meaning |
|---|---|---|
| `LAUNCH_HEIGHT` | 6,504,856 (mainnet, set 2026-12-17) | First block that may be an anchor |
| `ANCHOR_WINDOW` | 10,080 blocks | A claim must confirm within 10,080 blocks (about 7 days) of its anchor, so miners can claim from their own wallets when they like (regtest: 30) |
| `TIME_WINDOW` | 7200 s | Header time must be in `[anchor_time, anchor_time + 7200]` |
| `EPOCH` | 720 blocks | Difficulty period (~12 hours; regtest: 20) |
| `BLOCKS_PER_CLAIM` | 10 | The difficulty aims for one claim every 10 blocks, about one every 10 minutes like Bitcoin's blocks (divides `EPOCH`; regtest: 2) |
| `MAX_PER_BLOCK` | 20 | Valid claims counted per block; later ones in the block are void |
| `START_DIFFICULTY` | 1,000,000 | About one solution an hour for one 1.2 TH/s Bitaxe |
| `DECIMALS` | 8 | WORK amounts are integers of 10⁻⁸ WORK |
| `REWARD_0` | 1,000 WORK | Reward for each of the first `HALVING` claims |
| `HALVING` | 210,000 claims | The reward halves after every 210,000 valid claims |
| Max supply | → 420,000,000 WORK | Sum of the halving series; the reward stops when it rounds to 0 |

At one claim every 10 blocks (about 144 a day), each halving period lasts about 4 years, as in Bitcoin.

## 3. The work

### 3.1 Preimage (the stratum "coinbase")

```
coinb1      = "DPW" | 0x01 (protocol version) | network | script_type | hash160      26 bytes
extranonce1 = 4 bytes   chosen by the bridge, unique per connection
extranonce2 = 4 bytes   rolled by the miner
coinb2      = 0x00      1 byte (ESP-Miner refuses an empty coinb2)

preimage    = coinb1 | extranonce1 | extranonce2 | coinb2                           35 bytes
merkle_root = SHA256d(preimage)          (no merkle branches)
```

- `network`: `0x01` mainnet, `0x02` testnet, `0x03` regtest.
- `script_type`: `0x00` P2PKH, `0x01` P2SH.
- `hash160`: the 20-byte hash in the payout script.

So `script_type | hash160` names exactly one Dogecoin script, and the reward can only go there.

### 3.2 Header

The header uses Bitcoin's 80-byte layout and byte order:

| Field | Bytes | Rule |
|---|---|---|
| version | 4, LE | `(version & ~0x1FFFE000) == 0x20000000` (BIP320 rolling allowed) |
| prev_hash | 32 | Hash of the anchor block, in internal byte order |
| merkle_root | 32 | §3.1 |
| time | 4, LE | `anchor_time ≤ time ≤ anchor_time + TIME_WINDOW` |
| bits | 4, LE | Compact form of the target for the anchor's epoch (§5) |
| nonce | 4, LE | Free |

A solution is valid work when `SHA256d(header)`, read as a little-endian 256-bit integer, is
`≤ target(anchor_height)`. This is exactly how a Bitcoin block hash is checked against its target.

## 4. Claiming a solution

A claim is a Dogecoin transaction whose WORK message (§6) has a CLAIM section:

```
0x01 | out (1 byte) | version (4 LE) | anchor_height (4 LE) | time (4 LE)
     | extranonce1 (4) | extranonce2 (4) | nonce (4 LE)                         26 bytes
```

`out` is the output that receives the reward. An indexer rebuilds the header from the claim, using:

- the anchor block's hash and time at `anchor_height`;
- `script_type | hash160` read from output `out`;
- `bits` from §5.

The claim is **valid** when all of these hold:

1. The message is well-formed (§6), and output `out` exists and is P2PKH or P2SH.
2. `LAUNCH_HEIGHT ≤ anchor_height < claim_height` and `claim_height − anchor_height ≤ ANCHOR_WINDOW`.
3. The version and time rules in §3.2 hold.
4. The work hash is at or below the claim target (§5): the harder of the anchor's target and the
   target in force at `claim_height`.
5. The same work hash has never had a valid claim before. Claims are taken in chain order, block by
   block and transaction by transaction.
6. Fewer than `MAX_PER_BLOCK` valid claims come earlier in the same block.

A valid claim adds `reward(n)` WORK to output `out`, where `n` counts the valid claims before it.
`reward(n) = REWARD_0 >> (n / HALVING)` in base units. When that reaches 0, claims are still recorded but mint nothing.

An invalid claim mints nothing, and the rest of its message still applies.

Anyone may broadcast a claim, because only output `out` can receive the reward. A miner, a bridge or a
wallet can therefore pay the fee. Normally the miner's own wallet claims: output `out` pays the miner's
own address, so the claim costs the miner only the network fee.

## 5. Difficulty

The targets are 256-bit integers. `DIFF1 = 0xFFFF × 2²⁰⁸`, Bitcoin's difficulty-1 target.

- **Epochs:** epoch `e` covers blocks `[LAUNCH_HEIGHT + EPOCH·e, LAUNCH_HEIGHT + EPOCH·(e+1))`.
- **Starting target:** `T₀ = DIFF1 / START_DIFFICULTY`.
- **Adjustment:** when epoch `e` ends, let `C` be the number of valid claims confirmed in its blocks. Then
  `T_{e+1} = T_e × (EPOCH / BLOCKS_PER_CLAIM) / max(C, 1)`, that is `T_e × 72 / max(C, 1)` on mainnet.
  This is integer arithmetic: `EPOCH / BLOCKS_PER_CLAIM` is exact, then multiply first, then divide.
- **Clamps:** the new target is clamped to `[T_e / 4, T_e × 4]` and to at most `DIFF1`.
- **Rounding:** each epoch's target is rounded down through compact `bits`, so the target in force is
  `bits_to_target(target_to_bits(T))`.
- **Which target applies:** the header's `bits` are always the target of the epoch containing the
  anchor (that is what the miner hashed). The work hash must be at or below the **claim target**:
  `min(T_anchor_epoch, T_claim_epoch)`, where the claim epoch is the one containing `claim_height`.
  Mining on an old anchor from an easier epoch therefore gains nothing. If the difficulty rises before a
  solution is claimed, only solutions that also meet the new target still count (if it doubles, about
  half); if it falls, nothing changes.

Every anchor is at or after the end of the epoch whose count sets its target, so the target is always
known before anyone mines on that anchor.

## 6. The WORK message

A transaction carries at most one WORK message: the first output whose script is
`OP_RETURN <one push>`, where the push starts with `"DPW" | 0x01`. Dogecoin relays at most 80 bytes of
OP_RETURN data.

The rest of the push is a list of sections:

| Section | Layout |
|---|---|
| CLAIM | `0x01` + 25 bytes (§4); at most one per message |
| EDICT | `0x02` \| varint output \| varint amount |
| POINTER | `0x03` \| varint output; at most one per message |

Varints are unsigned LEB128, at most 10 bytes long, with no non-minimal encodings.

### Allocation

1. Add up the WORK held by every input.
2. Apply the edicts in order. Each moves `min(amount, unallocated)` to its output, and `amount = 0` means
   everything still unallocated. An edict may name the OP_RETURN output to burn on purpose.
3. A valid CLAIM's reward goes to its own `out`, separately from the edicts.
4. Whatever is left goes to the POINTER output if one is given. Otherwise it goes to the first output that
   is not OP_RETURN. If there is no such output, it is burned.

**A malformed message mints nothing and allocates nothing.** That covers an unknown section, a truncated
field, a second CLAIM or POINTER, or any output index that doesn't exist. All of the inputs' WORK then goes
to the first output that is not OP_RETURN. This differs from Runes and Bones, where a malformed message
burns everything.

A transaction with no WORK message moves its inputs' WORK to the first output that is not OP_RETURN.

## 7. Worked example

Anchor: Dogecoin block 6,502,600 (`4d6ed106…43c1a1`, time 1797532222). Payout: a dummy P2PKH hash of
twenty `0x11` bytes. The target is deliberately easy (`bits 1f100000`, about 1 in 4,096) so it solves at once.

```
coinb1       4450570101001111111111111111111111111111111111111111
extranonce1  00000001     extranonce2  00000000     coinb2  00
merkle_root  d23219532f658c247874978066206613cf52bd1858edbd089de51a0342512df1  (internal order)
header       00000020a1c143e65548c1caed2ba40bc629b18567fe2e5b00bf8ed9b282e9c206d16e4d
             d23219532f658c247874978066206613cf52bd1858edbd089de51a0342512df1
             7a2a246b 0000101f 58080000          (time 1797532282, nonce 2136)
work hash    000c08c1f50b8cfce879ff304141716e80fdbd514e914160595b9d089db7ad2e  (display order)
claim output 6a1e44505701010100000020c83863007a2a246b000000010000000058080000   (30 data bytes)
```

`reference/dogepow.py` and `reference/example.py` reproduce these values.

## 8. Mining through a stratum bridge

A bridge is a small stratum v1 server. A miner points at it like any pool, with its Dogecoin address as
the username.

- **`mining.subscribe`:** returns a unique 4-byte `extranonce1`, and `extranonce2_size = 4`.
- **`mining.configure`:** grants version rolling with mask `1fffe000`.
- **`mining.notify`:** sent on every new Dogecoin block, with `clean_jobs = true`:
  - `prevhash`: the new block's hash, in stratum's word-swapped hex;
  - `coinb1`: built for that miner's address;
  - `coinb2`: `00`;
  - merkle branches: none;
  - `version`: `20000000`;
  - `nbits`: the current target;
  - `ntime`: the anchor's time.
- **`mining.set_difficulty`:** a low share difficulty, so the miner's hashrate shows. Shares that also meet
  the real target are solutions.
- **On a solution:** a share that meets the claim target the next block will use is a solution. The
  bridge records it (the claim message and outputs) for the miner's wallet to claim within
  `ANCHOR_WINDOW` blocks.
  - Claim outputs: `[0]` the OP_RETURN with `out = 1`; `[1]` 0.01 DOGE to the miner's script (Dogecoin Core wallets refuse smaller outputs); `[2]…` change.
  - With `--broadcast` a bridge can instead claim straight away and pay from its own coins.
  - Nobody but the miner can take the reward: output 1 is fixed by the work.
- **The public pool:** `stratum+tcp://pool.doginals.store:3334` (also `pool.thedoginalsexplorer.com:3334`)
  runs this bridge without `--broadcast` and takes no fee. Its solutions are claimed from each miner's own
  wallet on DPAYMARKET (`doginals.store/dogepow`), which pays the network fee from that wallet. See
  `pool/` for how it is hosted.

Some scale numbers at the starting difficulty:

- One Bitaxe (~1.2 TH/s): about one solution an hour.
- A 100 TH/s machine: about 1.4 solutions a block, ten times the aim. Within two epochs (about a day)
  the difficulty rises until about one claim every 10 blocks is valid.

## 9. Later versions: WORK as fuel (outline, not specified yet)

- **DEPLOY:** create a new token by burning WORK. Shorter tickers cost more, as in Bones sealing. The deploy
  sets mint terms: amount per mint, cap, and price in WORK.
- **MINT:** pay the price in WORK and receive the mint amount. The WORK paid is locked into the token's
  pool; nobody can withdraw it.
- **POOL:** when a token mints out, a constant-product pool opens between WORK and that token, with a 1%
  fee. This gives every token a built-in market priced in mined WORK.

These sections are reserved as `0x04` and up.

## 10. Safety notes for wallets and markets

- WORK sits on ordinary coins. A wallet that does not know WORK may spend such a coin as plain DOGE and
  move the WORK by accident. Markets should guard these coins the way DPAYMARKET guards Bones and Dunes.
- Indexers must reach exactly the same answers. Releases should ship test vectors (§7) and replay checks.
- Reorgs: an indexer re-evaluates claims whenever the anchor or the claim block changes. It must keep
  the hash and time of the last `ANCHOR_WINDOW` blocks to check anchors.

## 11. Open questions

1. The final protocol name and the base token's ticker (WORK is kept for launch).
2. Supply schedule: `REWARD_0`, `HALVING`, decimals.
3. ~~`LAUNCH_HEIGHT`~~: decided, mainnet block 6,504,856; tested on regtest instead of testnet.
4. ~~`BLOCKS_PER_CLAIM`~~: decided 2026-12-18, one claim every 10 blocks (halvings about every 4 years).
5. ~~Who pays claim fees~~: decided, each miner claims from their own wallet and pays the network fee;
   the public pool takes no fee.
