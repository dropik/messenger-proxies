<#
.SYNOPSIS
Set up a new hop and connect it, from your machine, in one go.

.DESCRIPTION
For a fresh VPS (Debian 12/13) whose root password the provider gave you:
  1. bootstrap.sh as root (you type the root password once): admin user "debian" with your
     hop key, updates, firewall. Sends bootstrap.sh, forward.sh and hop-forward.service along.
  2. bootstrap.sh --finish as debian with the key: SSH keys only, forwarding of 5432 to the
     exit from the relay only, and from then on SSH only from the exit. Before this it checks
     that the exit reaches the hop's SSH port, so you can't be locked out.
  3. Checks that the hop answers through the exit (ssh -J) and forwarding runs.
  4. The exit: git pull, then exit/setup.sh HOP_IP (lets the hop in on 5432).
  5. The relay: git pull, then vless-hop/pg/add-hop.sh HOP_IP: login through the hop and the
     route, exit-db-N, monitoring, steering, then checks of the new path.
Each step is skipped when already done, so after a failure fix the cause and run it again.
Prints no secrets. The addresses you pass stay on your machine and the servers.

.EXAMPLE
./add-hop.ps1 -HopIp 203.0.113.10 -RelayIp 198.51.100.1 -ExitIp 192.0.2.1 -RelayKey ~/.ssh/relay -Name hop-2
#>
param(
    [Parameter(Mandatory)][string]$HopIp,
    [Parameter(Mandatory)][string]$RelayIp,
    [Parameter(Mandatory)][string]$ExitIp,
    [string]$Name = "hop",                         # the hop's hostname
    [string]$HopKey = "$HOME/.ssh/kz-hop",         # one key for all hops; created if missing (ed25519)
    [string]$RelayKey = "",                        # ssh key for root@relay (default: your agent)
    [string]$ExitUser = "debian",
    [string]$RelayRepo = "/root/messenger-proxies",
    [string]$ExitRepo = "messenger-proxies",       # relative to the exit user's home
    [switch]$DryRun                                # steps 1-4 as usual, step 5 only checks
)
$ErrorActionPreference = "Stop"
$here = $PSScriptRoot
foreach ($ip in $HopIp, $RelayIp, $ExitIp) {
    if ($ip -notmatch '^(\d{1,3}\.){3}\d{1,3}$') { throw "not an IPv4 address: $ip" }
}
$exit = "$ExitUser@$ExitIp"
$common = @("-o", "ConnectTimeout=15", "-o", "ServerAliveInterval=30")
$batch = $common + @("-o", "BatchMode=yes")
$relayArgs = $batch + $(if ($RelayKey) { @("-i", $RelayKey) } else { @() })

function Step($text) { Write-Host "`n== $text" -ForegroundColor Cyan }
function Ok($args_) { & ssh @args_ 2>$null | Out-Null; return $LASTEXITCODE -eq 0 }

# The hop's key
if (-not (Test-Path $HopKey)) {
    Step "creating the hop key $HopKey"
    & ssh-keygen -t ed25519 -f $HopKey -C hop -N "" | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "ssh-keygen failed" }
    Write-Host "   add it to your ssh-agent if you use one:  ssh-add $HopKey"
}
$hopArgs = $batch + @("-i", $HopKey, "-o", "StrictHostKeyChecking=accept-new")

$viaExit = $hopArgs + @("-J", $exit, "debian@$HopIp")
$direct = $hopArgs + @("debian@$HopIp")
if (Ok ($viaExit + @("systemctl is-active --quiet hop-forward"))) {
    Step "hop already set up and forwarding (steps 1-3 skipped)"
} else {
    if (-not (Ok ($direct + @("sudo -n true")))) {
        Step "1. bootstrap as root (type the root password from the provider when asked)"
        $script = "set -e; mkdir -p /root/hop; cd /root/hop`n"
        foreach ($f in "bootstrap.sh", "forward.sh", "hop-forward.service") {
            $b64 = [Convert]::ToBase64String([IO.File]::ReadAllBytes((Join-Path $here $f)))
            $script += "echo '$b64' | base64 -d | tr -d '\r' > $f`n"
        }
        $pub = (Get-Content "$HopKey.pub" -Raw).Trim()
        $script += "printf '%s\n' '$pub' > hop.pub`n"
        $script += "HOP_HOSTNAME='$Name' bash /root/hop/bootstrap.sh /root/hop/hop.pub < /dev/null`n"
        $script | & ssh @common -o StrictHostKeyChecking=accept-new "root@$HopIp" "tr -d '\r' > /root/hop-setup.sh && bash /root/hop-setup.sh && rm -f /root/hop-setup.sh"
        if ($LASTEXITCODE -ne 0) { throw "bootstrap failed (exit $LASTEXITCODE)" }
        if (-not (Ok ($direct + @("sudo -n true")))) { throw "key login as debian does not work after bootstrap" }
    } else {
        Step "1. bootstrap already done (key login works)"
    }

    Step "2. checking the exit reaches the hop's SSH port before locking it to the exit"
    & ssh @batch $exit "timeout 8 bash -c '</dev/tcp/$HopIp/22' && echo '   the exit reaches it'"
    if ($LASTEXITCODE -ne 0) { throw "the exit can't reach the hop's SSH port: not locking it (fix the route or provider firewall first)" }
    Step "2. finishing: keys only, forwarding, SSH from the exit only"
    & ssh @direct "sudo bash /root/hop/bootstrap.sh --finish $RelayIp $ExitIp"
    if ($LASTEXITCODE -ne 0) { throw "--finish failed (exit $LASTEXITCODE)" }

    Step "3. checking the hop through the exit"
    if (-not (Ok ($viaExit + @("systemctl is-active --quiet hop-forward")))) {
        throw "the hop does not answer through the exit, or hop-forward is not running"
    }
    Write-Host "   ok: log in from now on with  ssh -i $HopKey -J $exit debian@<hop>"
}

Step "4. the exit: letting the hop in on 5432"
& ssh @batch $exit "cd $ExitRepo && git pull -q --ff-only && cd vless-hop/pg/exit && sudo ./setup.sh $HopIp"
if ($LASTEXITCODE -ne 0) { throw "exit step failed (exit $LASTEXITCODE)" }

Step "5. the relay: checking and connecting the hop"
$flag = if ($DryRun) { "--dry-run " } else { "" }
& ssh @relayArgs "root@$RelayIp" "cd $RelayRepo && git pull -q --ff-only && bash vless-hop/pg/add-hop.sh $flag$HopIp"
if ($LASTEXITCODE -ne 0) { throw "relay step failed (exit $LASTEXITCODE)" }
Write-Host "`nDone." -ForegroundColor Green
