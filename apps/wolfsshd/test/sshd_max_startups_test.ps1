#!/usr/bin/env pwsh
#
# Windows regression test for wolfsshd MaxStartups enforcement.
#
# Holds the cap with raw TCP connections that never authenticate, then checks
# that the next one is dropped and that a slot comes back when a client hangs
# up. The cap applies to the service, which runs a thread per connection; -D
# serves one connection at a time. So this installs a temporary service, and
# needs an elevated shell.
#
# That a login gives its slot back is not covered here, as it would require a
# real Windows user account. sshd_max_startups_test.sh covers it on POSIX.
#
# Usage:
#   pwsh sshd_max_startups_test.ps1 -SshdExe <path-to-wolfsshd.exe> [-Port N]
#   (SshdExe also accepts the SSHD_PATH environment variable.)

param(
    [string]$SshdExe = $env:SSHD_PATH,
    [int]$Port = 22226
)

$ErrorActionPreference = "Stop"
$exitCode = 1
$cap = 3
$service = "wolfsshd-startups-test"

$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$repoRoot  = (Resolve-Path (Join-Path $scriptDir "..\..\..")).Path
$keyPath   = (Resolve-Path (Join-Path $repoRoot "keys\server-key.pem")).Path
$confFile  = Join-Path $scriptDir "sshd_config_test_startups"

if (-not $SshdExe -or -not (Test-Path $SshdExe)) {
    Write-Host "ERROR: wolfsshd.exe not found (pass -SshdExe or set SSHD_PATH)"
    exit 1
}
$SshdExe = (Resolve-Path $SshdExe).Path

@"
Port $Port
Protocol 2
LoginGraceTime 600
MaxStartups $cap
PasswordAuthentication yes
PermitEmptyPasswords no
UseDNS no
HostKey $keyPath
"@ | Out-File -FilePath $confFile -Encoding ASCII

# Returns the connected client once the server's banner arrives, or $null when
# the server drops the connection without one.
function Open-Raw {
    $client = New-Object System.Net.Sockets.TcpClient
    try {
        $client.Connect("127.0.0.1", $Port)
        $stream = $client.GetStream()
        $stream.ReadTimeout = 10000
        $buf = New-Object byte[] 256
        $n = $stream.Read($buf, 0, $buf.Length)
        if ($n -ge 4 -and
                [Text.Encoding]::ASCII.GetString($buf, 0, 4) -eq "SSH-") {
            return $client
        }
    }
    catch {
        # refused or reset, the same as a close here
    }
    $client.Close()
    return $null
}

# The server needs a moment to start, and to notice that a client hung up.
function Open-RawRetry {
    for ($i = 0; $i -lt 40; $i++) {
        $client = Open-Raw
        if ($client) { return $client }
        Start-Sleep -Milliseconds 250
    }
    return $null
}

$held = @()
$created = $false
try {
    # The service runs as SYSTEM, which has to read the config and host key.
    icacls $confFile /grant "NT AUTHORITY\SYSTEM:R" /q | Out-Null
    icacls $keyPath /grant "NT AUTHORITY\SYSTEM:R" /q | Out-Null

    New-Service -Name $service -BinaryPathName `
        "`"$SshdExe`" -f `"$confFile`" -p $Port" | Out-Null
    $created = $true
    Start-Service -Name $service

    for ($i = 1; $i -le $cap; $i++) {
        $client = Open-RawRetry
        if (-not $client) { throw "connection $i under the cap was dropped" }
        $held += $client
    }

    $extra = Open-Raw
    if ($extra) {
        $extra.Close()
        throw "connection over the cap of $cap was served"
    }

    $held[0].Close()
    $client = Open-RawRetry
    if (-not $client) { throw "slot not freed when the client hung up" }
    $held[0] = $client

    $extra = Open-Raw
    if ($extra) {
        $extra.Close()
        throw "one hang up freed more than one slot"
    }

    Write-Host "PASS: MaxStartups limits unauthenticated connections"
    $exitCode = 0
}
catch {
    Write-Host "FAIL: $_"
    $exitCode = 1
}
finally {
    foreach ($client in $held) { $client.Close() }
    if ($created) {
        Stop-Service -Name $service -Force -ErrorAction SilentlyContinue
        sc.exe delete $service | Out-Null
    }
    Remove-Item $confFile -ErrorAction SilentlyContinue
}

exit $exitCode
