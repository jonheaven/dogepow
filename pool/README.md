# Hosting the public DogePoW pool

The public pool is `stratum+tcp://pool.doginals.store:3334` (also `pool.thedoginalsexplorer.com:3334`).
It is the bridge from `../bridge/bridge.py`, running on the same machine as the Dogecoin node, behind a
small relay server so the node's home IP is never published.

```
miner ──► pool.doginals.store:3334 ──► relay VPS ══ SSH reverse tunnel ══► node PC 127.0.0.1:3334 ──► bridge ──► dogecoind
          (DNS only, no proxy)         (port 3334)   (opened by the node PC)
```

- No router port-forward and no Windows Firewall opening: the node PC only makes an outgoing SSH
  connection.
- Cloudflare's proxy can't sit in front: it carries web traffic only, and stratum is plain TCP
  (Cloudflare Spectrum's arbitrary-TCP mode is an Enterprise feature). The DNS records are therefore
  **DNS only** (grey cloud) and point at the relay, not at the node.
- **The pool spends real DOGE.** Every solution is claimed from the node's wallet: 0.01 DOGE to the
  miner's payout output plus the network fee (`--max-fee` caps one claim's fee, 1 DOGE here), and at
  most `--max-doge-per-day` in any 24 hours (`-MaxDogePerDay`, 100 DOGE unless you pass another
  value; solutions past it are dropped unsent and logged). Before the launch block it hands out no
  work and spends nothing.

## 1. The relay (Ubuntu VPS)

A dedicated account that can do one thing: hold port 3334 open for the tunnel. It has no shell and
can't open any other port.

```bash
useradd --system --create-home --shell /usr/sbin/nologin pooltunnel
install -d -m 700 -o pooltunnel -g pooltunnel /home/pooltunnel/.ssh
# one line, with the public half of the node PC's tunnel key:
echo 'restrict,port-forwarding,permitlisten="0.0.0.0:3334",command="/usr/sbin/nologin" ssh-ed25519 AAAA... dogepow-pool-tunnel' \
  > /home/pooltunnel/.ssh/authorized_keys
chown pooltunnel:pooltunnel /home/pooltunnel/.ssh/authorized_keys && chmod 600 /home/pooltunnel/.ssh/authorized_keys
```

Let that account (only that account) open the port on the public interface. Append this to the **end**
of `/etc/ssh/sshd_config`. Don't put it in `sshd_config.d/`: that folder is included near the top of
the main file, and a `Match` block there would swallow every setting after the include.

```
# DogePoW pool relay: the node PC holds a reverse tunnel; miners reach it on 3334
Match User pooltunnel
    GatewayPorts clientspecified
    AllowTcpForwarding remote
    PermitListen 0.0.0.0:3334
    PermitTTY no
    X11Forwarding no
    ClientAliveInterval 30
    ClientAliveCountMax 3
```

```bash
cp /etc/ssh/sshd_config /etc/ssh/sshd_config.bak   # before editing
sshd -t && systemctl reload ssh                     # reload keeps existing sessions
ufw allow 3334/tcp comment 'DogePoW pool'
sshd -T -C user=pooltunnel,host=x,addr=1.2.3.4 | grep -Ei 'gatewayports|permitlisten'   # check
```

`ClientAliveInterval 30` makes the relay notice a dead tunnel within about 90 seconds, so the node PC
can open a new one quickly.

Through the tunnel every miner reaches the bridge from 127.0.0.1, so the bridge can't limit
connections per miner itself. Limit them on the relay instead: in `/etc/ufw/before.rules`, right
after the `-A ufw-before-input -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT` line, add

```
-A ufw-before-input -p tcp --dport 3334 --syn -m connlimit --connlimit-above 20 --connlimit-mask 32 -j REJECT --reject-with tcp-reset
```

(and the same in `before6.rules` with `ufw6-before-input` and `--connlimit-mask 128`), then
`ufw reload`. One address can then hold at most 20 connections, plenty for a farm of miners.

## 2. DNS

An `A` record for each pool name, pointing at the relay, **DNS only**:

| Name | Type | Content | Proxy |
| --- | --- | --- | --- |
| `pool.doginals.store` | A | relay IP | DNS only |
| `pool.thedoginalsexplorer.com` | A | relay IP | DNS only |

## 3. The node PC (Windows)

1. Make the tunnel key and save the relay's host key (it was checked on the first SSH login):

   ```powershell
   ssh-keygen -t ed25519 -N '""' -C dogepow-pool-tunnel -f $HOME\.ssh\dogepow_tunnel
   ssh-keygen -F <relay ip> -f $HOME\.ssh\known_hosts | Select-String -NotMatch '^#' | Out-File -Encoding ascii pool\known_hosts
   ```

2. From an **administrator** PowerShell, run
   [install-dogepow-pool.ps1](install-dogepow-pool.ps1) `-Relay pooltunnel@<relay ip>`. It finds the
   bridge next to it, Python and nssm.exe ([nssm.cc](https://nssm.cc)) on `PATH`, and the node's
   `dogecoin.conf` in `%APPDATA%\Dogecoin`; pass `-Python`, `-Nssm`, `-NodeConf`, `-TunnelKey`,
   `-NodeService` (default `DogecoinCore`) and so on to change them. It installs two NSSM services that
   start with Windows and restart if they stop:
   - **DogePowTunnel:** `ssh -N -R 0.0.0.0:3334:127.0.0.1:3334 pooltunnel@relay`, with the key copied to
     `C:\ProgramData\dogepow-tunnel` (SYSTEM and Administrators only).
   - **DogePowPool:** `bridge.py --bind 127.0.0.1 --port 3334 --broadcast --spend-real-doge --max-fee 1 --max-doge-per-day 100`,
     started after the Dogecoin node's service.

   Your normal account can then `Stop-Service DogePowPool` (which stops the spending) or restart either
   service without an admin prompt. Logs go to `pool\logs` (`DogePowPool.log`, `DogePowTunnel.log`,
   `solutions.jsonl`).

3. **Fund the node wallet.** Claims are paid from the Dogecoin node's own wallet, so send it plain
   DOGE (from an exchange or a wallet with no inscriptions on those coins) to an address of its own,
   e.g. `dogecoin-cli getnewaddress dogepow-pool`. Keep only a few days of budget there: the service
   needs the wallet unlocked. Back it up (`dogecoin-cli backupwallet <file>`) after creating the
   address. The bridge pays only from coins of `--min-funding-coin` (5 DOGE) or more and locks smaller
   ones, since a small coin may carry an inscription or tokens that a fee would lose, and its
   payout outputs are locked too. At 0.01 DOGE plus about 0.003 DOGE fee per claim, 100 DOGE pays for
   roughly 8,000 claims.

4. The market shows the pool on `/dogepow` from `DOGEPOW_POOL_URL=stratum+tcp://pool.doginals.store:3334`
   in its `.env`.

## Testing without spending

Run the bridge without `--broadcast --spend-real-doge`, open the same tunnel by hand, and connect as a
miner from anywhere:

```powershell
python ..\bridge\bridge.py --conf <dogecoin.conf> --bind 127.0.0.1 --port 3334
ssh -i $HOME\.ssh\dogepow_tunnel -N -o ExitOnForwardFailure=yes -R 0.0.0.0:3334:127.0.0.1:3334 pooltunnel@<relay ip>
```

A `mining.subscribe` then `mining.authorize` with a Dogecoin address to `pool.doginals.store:3334`
should answer with an extranonce and `true`. Also check the limits hold: `ssh … pooltunnel@relay id`
must print "This account is currently not available", and `-R 0.0.0.0:4444:…` must fail.
