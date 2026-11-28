# Bound and observe the actual installer while preparing a disposable CI guest.
$ErrorActionPreference = 'Stop'
$hostUrl = 'http://10.0.2.2:39472'
$timeoutSeconds = 180
$pollSeconds = 15
$requestTimeoutSeconds = 5
$tailLines = 20
$stdout = Join-Path $PSScriptRoot 'install.stdout.log'
$stderr = Join-Path $PSScriptRoot 'install.stderr.log'
$script = Join-Path $PSScriptRoot 'install-driver-real.ps1'
function Report-Progress($phase) {
    $message = @{ phase = $phase; stdout = ''; stderr = '' }
    if (Test-Path $stdout) { $message.stdout = (Get-Content $stdout -Tail $tailLines) -join "`n" }
    if (Test-Path $stderr) { $message.stderr = (Get-Content $stderr -Tail $tailLines) -join "`n" }
    Invoke-RestMethod "$hostUrl/progress" -Method Post -ContentType 'application/json' -Body ($message | ConvertTo-Json) -TimeoutSec $requestTimeoutSeconds | Out-Null
}
Report-Progress 'installer-start'
$command = "Set-PSDebug -Trace 1; & '$script'"
$encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($command))
$process = Start-Process powershell.exe -ArgumentList @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-EncodedCommand', $encoded) -PassThru -RedirectStandardOutput $stdout -RedirectStandardError $stderr
try {
    $deadline = (Get-Date).AddSeconds($timeoutSeconds)
    while (-not $process.WaitForExit($pollSeconds * 1000)) {
        Report-Progress 'installer-running'
        if ((Get-Date) -gt $deadline) { throw 'Actual driver installer exceeded the preparation deadline' }
    }
    Report-Progress 'installer-exited'
    if ($process.ExitCode -ne 0) { throw "Actual driver installer failed: $($process.ExitCode)" }
} finally {
    if (-not $process.HasExited) { Stop-Process -Id $process.Id -Force }
}
