param([string]$HostUrl)
$ErrorActionPreference = 'Stop'
$requestTimeoutSeconds = 120
$jsonDepth = 8
if (-not $env:KNIGHTBUS_NATIVE_RUN_AUTH) { throw 'Missing native CI run credential' }
$headers = @{ Authorization = $env:KNIGHTBUS_NATIVE_RUN_AUTH }
$result = @{ passed = $false; assertions = @(); error = $null }
try {
    $controllers = @(Get-PnpDevice | Where-Object InstanceId -like 'ROOT\USBIP_WIN2*')
    if ($controllers.Count -ne 1 -or $controllers[0].Status -ne 'OK') { throw 'The real Windows controller is not ready' }
    $result.assertions += 'hosted_windows_signed_controller_ready'
    $config = Invoke-RestMethod "$HostUrl/config" -Headers $headers -TimeoutSec $requestTimeoutSeconds
    $null = & (Join-Path $PSScriptRoot 'native-test.ps1') -HostUrl $HostUrl -Configuration $config -Headers $headers
    $result.passed = $true
} catch {
    $result.error = $_.ToString()
} finally {
    $partial = Join-Path $PSScriptRoot 'native-assertions.json'
    if (Test-Path $partial) {
        foreach ($assertion in (Get-Content $partial -Raw | ConvertFrom-Json)) {
            $result.assertions += [string]$assertion
        }
    }
    $result | ConvertTo-Json -Depth $jsonDepth | Set-Content (Join-Path $PSScriptRoot 'windows-result.json') -Encoding utf8
}
if (-not $result.passed) { exit 1 }
