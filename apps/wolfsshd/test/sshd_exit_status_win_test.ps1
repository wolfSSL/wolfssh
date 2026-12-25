#!/usr/bin/env pwsh
# Exercise the Windows console helper directly with the pipes used by wolfsshd.
param([string]$SshdExe = $env:SSHD_PATH)

$ErrorActionPreference = 'Stop'

function Invoke-ConsoleHelper([string]$Command) {
    $process = [System.Diagnostics.Process]::new()
    try {
        $start = $process.StartInfo
        $start.FileName = $SshdExe
        $start.ArgumentList.Add('-r')
        $start.ArgumentList.Add($Command)
        $start.UseShellExecute = $false
        $start.RedirectStandardInput = $true
        $start.RedirectStandardOutput = $true
        $start.RedirectStandardError = $true
        [void]$process.Start()
        $stdout = $process.StandardOutput.ReadToEndAsync()
        $stderr = $process.StandardError.ReadToEndAsync()
        if (-not $process.WaitForExit(15000)) {
            $process.Kill($true)
            throw "Timed out running $Command"
        }
        return $process.ExitCode
    }
    finally {
        $process.Dispose()
    }
}

foreach ($expected in 0, 3) {
    $actual = Invoke-ConsoleHelper ('"{0}" /d /c exit {1}' -f $env:ComSpec, $expected)
    if ($actual -ne $expected) {
        throw "Expected exit code $expected, got $actual"
    }
}

$missing = Join-Path $env:TEMP "$([guid]::NewGuid()).exe"
if ((Invoke-ConsoleHelper ('"{0}"' -f $missing)) -eq 0) {
    throw 'The console helper reported success for a missing executable'
}
