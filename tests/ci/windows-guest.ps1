# Entry point inside the disposable Windows guest. The host supplies this run's
# payload over QEMU's host-only NAT link; there is no public service or account.
$ErrorActionPreference = 'Stop'
$hostUrl = 'http://10.0.2.2:39472'
$readyTimeoutSeconds = 600
$requestTimeoutSeconds = 15
$pollSeconds = 2
$root = 'C:\KnightBus'
$result = @{ passed = $false; assertions = @(); error = $null }
Start-Transcript -Path (Join-Path $root 'guest.log') -Force
try {
    $deadline = (Get-Date).AddSeconds($readyTimeoutSeconds)
    $config = $null
    while ((Get-Date) -lt $deadline) {
        try { $config = Invoke-RestMethod "$hostUrl/config" -TimeoutSec $requestTimeoutSeconds; break }
        catch { Start-Sleep $pollSeconds }
    }
    if (-not $config) { throw 'Host configuration was not reachable' }
    $result.assertions += 'windows_guest_booted_and_reached_host'
    Invoke-WebRequest "$hostUrl/payload.zip" -OutFile (Join-Path $root 'payload.zip') -UseBasicParsing -TimeoutSec $readyTimeoutSeconds
    Expand-Archive (Join-Path $root 'payload.zip') -DestinationPath $root -Force
    & (Join-Path $root 'install-driver.ps1')
    $controllers = @(Get-PnpDevice | Where-Object InstanceId -like 'ROOT\USBIP_WIN2*')
    if ($controllers.Count -ne 1 -or $controllers[0].Status -ne 'OK') { throw 'The actual USB/IP controller did not start in the guest' }
    $result.assertions += 'signed_driver_controller_started_in_guest'
    # The next stage supplies a full native test script with the built importer.
    $test = Join-Path $root 'native-test.ps1'
    if (Test-Path $test) {
        $checks = & $test -HostUrl $hostUrl -Configuration $config
        $result.assertions += @($checks)
    }
    $result.passed = $true
} catch {
    $result.error = $_.ToString()
} finally {
    Stop-Transcript
    $result.log = Get-Content (Join-Path $root 'guest.log') -Raw
    try {
        Invoke-RestMethod "$hostUrl/result" -Method Post -ContentType 'application/json' -Body ($result | ConvertTo-Json -Depth 8) -TimeoutSec $requestTimeoutSeconds
    } catch { Write-Output $_ }
    & shutdown.exe /s /t 0
}
