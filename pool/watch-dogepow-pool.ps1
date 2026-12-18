# Lightweight non-elevated supervisor for DogePoW Stratum/PPS bridge and SSH reverse tunnel.
# Checks every 10s without disturbing healthy processes; restarts either if it exits.
$ErrorActionPreference = 'Continue'

$LogDir   = 'C:\Users\dogeserver\projects\dogepow\pool\logs'
$PidFile  = Join-Path $LogDir 'watchdog.pid'
$WatchLog = Join-Path $LogDir 'watchdog.log'
New-Item -ItemType Directory -Force $LogDir | Out-Null

function Write-WLog([string]$msg) {
  $ts = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss')
  Add-Content -Path $WatchLog -Value "$ts $msg" -Encoding UTF8
}

# Prevent duplicate watchdogs
if (Test-Path $PidFile) {
  $oldPid = (Get-Content $PidFile -ErrorAction SilentlyContinue | Select-Object -First 1)
  if ($oldPid -and ($oldPid -match '^\d+$') -and ([int]$oldPid -ne $PID)) {
    if (Get-Process -Id ([int]$oldPid) -ErrorAction SilentlyContinue) {
      exit 0
    }
  }
}
Set-Content -Path $PidFile -Value $PID -Encoding ASCII
Write-WLog "watchdog started (PID $PID)"

$SshExe     = "$env:WINDIR\System32\OpenSSH\ssh.exe"
$SshArgs    = '-N -i C:\Users\dogeserver\.ssh\dogepow_tunnel -o UserKnownHostsFile=C:\Users\dogeserver\projects\dogepow\pool\known_hosts -o StrictHostKeyChecking=yes -o BatchMode=yes -o ExitOnForwardFailure=yes -o ServerAliveInterval=30 -o ServerAliveCountMax=3 -R 0.0.0.0:3334:127.0.0.1:3334 pooltunnel@157.173.198.7'
$PyExe      = 'C:\Users\dogeserver\AppData\Local\Programs\Python\Python312\python.exe'
$BridgeArgs = '-u C:\Users\dogeserver\projects\dogepow\bridge\bridge.py --conf C:\Users\dogeserver\projects\dogecoin-data\dogecoin.conf --bind 127.0.0.1 --port 3334 --pps-http-bind 127.0.0.1 --pps-http-port 3335 --solutions C:\Users\dogeserver\projects\dogepow\pool\logs\solutions.jsonl'
$TunOut     = Join-Path $LogDir 'DogePowTunnel.out.log'
$TunErr     = Join-Path $LogDir 'DogePowTunnel.log'
$BrgOut     = Join-Path $LogDir 'bridge.out.log'
$BrgErr     = Join-Path $LogDir 'bridge.err.log'

while ($true) {
  try {
    $procs = Get-CimInstance Win32_Process -Filter "Name = 'ssh.exe' OR Name = 'python.exe'"
    $hasTunnel = $procs | Where-Object { $_.Name -eq 'ssh.exe' -and $_.CommandLine -like '*-R 0.0.0.0:3334:127.0.0.1:3334*' }
    if (-not $hasTunnel) {
      Write-WLog 'DogePow SSH tunnel missing — restarting ssh.exe'
      Start-Process -FilePath $SshExe -ArgumentList $SshArgs -WindowStyle Hidden -RedirectStandardOutput $TunOut -RedirectStandardError $TunErr
    }
    $hasBridge = $procs | Where-Object { $_.Name -eq 'python.exe' -and $_.CommandLine -like '*bridge.py*' -and $_.CommandLine -like '*--port 3334*' }
    if (-not $hasBridge) {
      Write-WLog 'DogePow bridge.py missing — restarting bridge.py'
      Start-Process -FilePath $PyExe -ArgumentList $BridgeArgs -WorkingDirectory 'C:\Users\dogeserver\projects\dogepow\bridge' -WindowStyle Hidden -RedirectStandardOutput $BrgOut -RedirectStandardError $BrgErr
    }
  } catch {
    Write-WLog ("watchdog check error: " + $_.Exception.Message)
  }
  Start-Sleep -Seconds 10
}
