param([string]$HostUrl, $Configuration, [hashtable]$Headers = @{})
$ErrorActionPreference = 'Stop'
$root = $PSScriptRoot
$executable = Join-Path $root 'knightbus-windows-importer.exe'
$state = Join-Path $root 'identity'
$stop = Join-Path $root 'stop'
$timeoutSeconds = 45
$pollMilliseconds = 200
$checks = [Collections.Generic.List[string]]::new()
$importer = $null
try {
    Add-Type -Path (Join-Path $root 'hid-reader.cs')
    [KnightBusHidOracle]::ExcludePresentDevices()
    $fingerprint = (& $executable identity $state).Trim()
    if ($LASTEXITCODE -ne 0) { throw 'Importer identity initialization failed' }
    $exporterCertificate = Join-Path $root 'exporter.der'
    [IO.File]::WriteAllBytes($exporterCertificate, [Convert]::FromBase64String($Configuration.certificate))
    & $executable pair $state $exporterCertificate $Configuration.fingerprint
    if ($LASTEXITCODE -ne 0) { throw 'Importer pairing failed' }
    $enrollment = @{
        fingerprint = $fingerprint
        certificate = [Convert]::ToBase64String([IO.File]::ReadAllBytes((Join-Path $state 'certificate.der')))
    }
    $remote = Invoke-RestMethod "$HostUrl/enroll" -Headers $Headers -Method Post -ContentType 'application/json' -Body ($enrollment | ConvertTo-Json) -TimeoutSec $timeoutSeconds
    $checks.Add('fresh_identities_paired_in_both_real_hosts')
    $arguments = @('--tls', $remote.data, $remote.control, $state, $Configuration.fingerprint, $remote.bus, "until-stop=$stop")
    $importer = Start-Process $executable -ArgumentList $arguments -PassThru -RedirectStandardOutput (Join-Path $root 'importer.stdout.log') -RedirectStandardError (Join-Path $root 'importer.stderr.log')
    # Keep the OS handle so Windows PowerShell can retrieve ExitCode after exit.
    # https://github.com/PowerShell/PowerShell/issues/5421
    $null = $importer.Handle
    $deadline = (Get-Date).AddSeconds($timeoutSeconds)
    while (-not [KnightBusHidOracle]::PresentInWindows()) {
        if ($importer.HasExited) { throw 'Real importer exited before Windows HID enumeration' }
        if ((Get-Date) -gt $deadline) { throw 'Windows did not enumerate the imported HID fixture' }
        Start-Sleep -Milliseconds $pollMilliseconds
    }
    $checks.Add('real_windows_importer_attached_over_knightbus_tls')
    foreach ($assertion in [KnightBusHidOracle]::Run()) { $checks.Add($assertion) }
    [IO.File]::WriteAllText($stop, 'stop')
    if (-not $importer.WaitForExit($timeoutSeconds * 1000)) { throw 'Importer did not retire its native device' }
    if ($null -eq $importer.ExitCode) { throw 'Importer exit code was unavailable' }
    if ($importer.ExitCode -ne 0) { throw "Importer failed during detach: exit $($importer.ExitCode)" }
    $deadline = (Get-Date).AddSeconds($timeoutSeconds)
    while ([KnightBusHidOracle]::PresentInWindows()) {
        if ((Get-Date) -gt $deadline) { throw 'Native HID device remained after detach' }
        Start-Sleep -Milliseconds $pollMilliseconds
    }
    $checks.Add('windows_hid_device_removed_after_detach')
    $log = Get-Content (Join-Path $root 'importer.stderr.log') -Raw
    if ($log -notmatch 'Native detach confirmed; remaining budget: Usage \{ bytes: 0, requests: 0 \}') { throw 'Native importer credits were not fully retired' }
    $checks.Add('native_windows_importer_budget_zero_after_detach')
    return $checks.ToArray()
} finally {
    ConvertTo-Json -InputObject @($checks.ToArray()) | Set-Content (Join-Path $root 'native-assertions.json') -Encoding utf8
    if ($importer -and -not $importer.HasExited) { Stop-Process -Id $importer.Id -Force }
    foreach ($name in @('importer.stdout.log', 'importer.stderr.log')) {
        $path = Join-Path $root $name
        if (Test-Path $path) { Write-Host (Get-Content $path -Raw) }
    }
}
