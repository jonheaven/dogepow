# One-time setup of a DogePoW (WORK) pool on a Windows PC that runs a Dogecoin node. Run it once from
# an ADMIN PowerShell (see README.md in this folder for the relay server and DNS):
#   powershell -ExecutionPolicy Bypass -File pool\install-dogepow-pool.ps1 -Relay pooltunnel@<relay ip>
#
# How the pool is reached:  miner -> your pool name:3334 (DNS only) -> the relay server
#   -> SSH reverse tunnel -> this PC 127.0.0.1:3334 -> bridge. Your home IP is never published, and no
#   router port-forward or Windows Firewall opening is needed. On the relay, the account "pooltunnel"
#   can only hold port 3334 open (no shell, no other ports).
#
# What it installs (NSSM services, run as SYSTEM, start with Windows, restarted if they stop):
# 1. DogePowTunnel: ssh.exe keeping the tunnel to the relay open (key copied to
#    C:\ProgramData\dogepow-tunnel, readable by SYSTEM and Administrators only).
# 2. DogePowPool: the stratum bridge on 127.0.0.1:3334, started after the node's service.
#    THE POOL SPENDS REAL DOGE: every solution a miner finds is claimed from the node's wallet,
#    0.01 DOGE to the miner's payout output plus the network fee (capped at 1 DOGE per claim).
#    Before the launch block it hands out no work and spends nothing.
# 3. Lets the account that ran it start/stop/restart both without an admin prompt.
#
# Stop the pool (and its spending) any time:  Stop-Service DogePowPool
# Needs: nssm.exe (nssm.cc) on PATH or -Nssm, Python 3 on PATH or -Python, Windows OpenSSH client.

param(
  [string]$Relay       = '',                                   # pooltunnel@<relay ip>, required
  [string]$Nssm        = 'nssm.exe',
  [string]$Python      = 'python.exe',
  [string]$Ssh         = "$env:WINDIR\System32\OpenSSH\ssh.exe",
  [string]$BridgeDir   = (Join-Path $PSScriptRoot '..\bridge'),
  [string]$NodeConf    = "$env:APPDATA\Dogecoin\dogecoin.conf",
  [string]$LogDir      = (Join-Path $PSScriptRoot 'logs'),
  [string]$TunnelKey   = "$HOME\.ssh\dogepow_tunnel",
  [string]$KnownHosts  = (Join-Path $PSScriptRoot 'known_hosts'),  # the relay's host key line(s)
  [string]$NodeService = 'DogecoinCore',
  [int]$Port           = 3334,
  [double]$MaxDogePerDay = 100     # the pool stops sending claims once the last 24 h cost this much DOGE (0 = no limit)
)

$ErrorActionPreference = 'Continue'
if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
  Write-Host 'Run this from an ADMIN PowerShell (right-click PowerShell > Run as administrator).' -ForegroundColor Red
  exit 1
}

if (-not $Relay) { Write-Host 'Pass the relay: -Relay pooltunnel@<relay ip>' -ForegroundColor Red; exit 1 }
foreach ($need in @($Nssm, $Python)) {
  if (-not (Get-Command $need -ErrorAction SilentlyContinue)) { Write-Host "Not found: $need (pass its full path)" -ForegroundColor Red; exit 1 }
}
foreach ($need in @($Ssh, "$BridgeDir\bridge.py", $NodeConf, $TunnelKey, $KnownHosts)) {
  if (-not (Test-Path $need)) { Write-Host "Not found: $need" -ForegroundColor Red; exit 1 }
}
$nssm = (Get-Command $Nssm).Source; $py = (Get-Command $Python).Source
$ssh = $Ssh; $dir = (Resolve-Path $BridgeDir).Path; $conf = $NodeConf; $logs = $LogDir; $port = $Port
$secret = 'C:\ProgramData\dogepow-tunnel'
New-Item -ItemType Directory -Force $logs | Out-Null

# an earlier version of this script opened the Windows firewall; the VPS relay doesn't need it
Get-NetFirewallRule -DisplayName 'DogePoW pool' -ErrorAction SilentlyContinue | Remove-NetFirewallRule

# ---- tunnel key, readable by SYSTEM and Administrators only ------------------------------------
New-Item -ItemType Directory -Force $secret | Out-Null
Copy-Item $TunnelKey "$secret\key" -Force
Copy-Item $KnownHosts "$secret\known_hosts" -Force
icacls $secret /inheritance:r /grant:r 'SYSTEM:(OI)(CI)F' 'Administrators:(OI)(CI)F' | Out-Null
icacls "$secret\*" /reset | Out-Null
icacls "$secret\key" /setowner 'Administrators' | Out-Null

function Install-Svc($name, $exe, $params, $display, $desc, $depend) {
  if (Get-Service $name -ErrorAction SilentlyContinue) {
    & $nssm stop $name | Out-Null
    & $nssm set $name Application $exe | Out-Null
    & $nssm set $name AppParameters $params | Out-Null
  } else {
    & $nssm install $name $exe $params | Out-Null
  }
  & $nssm set $name DisplayName $display | Out-Null
  & $nssm set $name Description $desc | Out-Null
  & $nssm set $name AppDirectory $dir | Out-Null
  if ($depend) { & $nssm set $name DependOnService $depend | Out-Null }
  & $nssm set $name Start SERVICE_DELAYED_AUTO_START | Out-Null
  & $nssm set $name AppExit Default Restart | Out-Null
  & $nssm set $name AppRestartDelay 15000 | Out-Null
  & $nssm set $name AppStdout "$logs\$name.log" | Out-Null
  & $nssm set $name AppStderr "$logs\$name.log" | Out-Null
  & $nssm set $name AppRotateFiles 1 | Out-Null
  & $nssm set $name AppRotateOnline 1 | Out-Null
  & $nssm set $name AppRotateBytes 10485760 | Out-Null
  $user = (Get-CimInstance Win32_ComputerSystem).UserName
  if (-not $user) { $user = "$env:USERDOMAIN\$env:USERNAME" }
  $sid = (New-Object Security.Principal.NTAccount($user)).Translate([Security.Principal.SecurityIdentifier]).Value
  sc.exe sdset $name "D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCLCSWLOCRRC;;;IU)(A;;CCLCSWLOCRRC;;;SU)(A;;CCLCSWRPWPDTLOCRRC;;;$sid)" | Out-Null
}

# ---- 1. the tunnel -----------------------------------------------------------------------------
$tunnel = "-N -i `"$secret\key`" -o UserKnownHostsFile=`"$secret\known_hosts`" -o StrictHostKeyChecking=yes -o BatchMode=yes " +
          "-o ExitOnForwardFailure=yes -o ServerAliveInterval=30 -o ServerAliveCountMax=3 " +
          "-R 0.0.0.0:${port}:127.0.0.1:${port} $Relay"
Install-Svc 'DogePowTunnel' $ssh $tunnel 'DogePoW pool tunnel (relay)' 'Keeps the SSH tunnel to the relay open so miners reach the pool.' $null

# ---- 2. the pool -------------------------------------------------------------------------------
$pool = "-u `"$dir\bridge.py`" --conf `"$conf`" --bind 127.0.0.1 --port $port --broadcast --spend-real-doge --max-fee 1 --max-doge-per-day $MaxDogePerDay --solutions `"$logs\solutions.jsonl`""
Install-Svc 'DogePowPool' $py $pool 'DogePoW pool (stratum bridge)' 'Public WORK mining pool. Claims solutions with real DOGE from the node wallet. projects\dogepow\bridge\bridge.py' $NodeService

Start-Service DogePowTunnel
Start-Service DogePowPool
Start-Sleep -Seconds 8
Write-Host ''
foreach ($n in 'DogePowTunnel', 'DogePowPool') { Write-Host "${n}: $((Get-Service $n).Status)" -ForegroundColor Green }
Get-Content "$logs\DogePowPool.log" -Tail 2 -ErrorAction SilentlyContinue
Get-Content "$logs\DogePowTunnel.log" -Tail 2 -ErrorAction SilentlyContinue
Write-Host ''
Write-Host "Miners use: stratum+tcp://<your pool name>:$port   user = their Dogecoin address   password = x" -ForegroundColor Cyan
