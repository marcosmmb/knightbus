# Inspect a downloaded copy only; the original artifact remains immutable.
$ErrorActionPreference = 'Stop'
$root = Join-Path $env:RUNNER_TEMP 'image-check'
New-Item -ItemType Directory -Force $root | Out-Null
Start-Transcript -Path (Join-Path $root 'boot-configuration.txt')
$image = Join-Path $env:RUNNER_TEMP 'guest-image\windows.vhd'
$hiveName = 'KnightBusGuestSystem'
$hiveLoaded = $false
$mounted = $null
try {
    if (Test-Path "Registry::HKEY_LOCAL_MACHINE\$hiveName") { throw 'Guest inspection registry mount already exists' }
    $mounted = Mount-DiskImage -ImagePath $image -Access ReadWrite -PassThru
    $disk = $mounted | Get-Disk
    if ($disk.IsBoot -or $disk.IsSystem) { throw 'Refusing to inspect the host OS disk' }
    $disk | Select-Object Number, PartitionStyle, Size | Format-List
    $osRoot = $null
    foreach ($partition in @($disk | Get-Partition)) {
        if (-not $partition.DriveLetter) {
            $partition | Add-PartitionAccessPath -AssignDriveLetter
            $partition = Get-Partition -DiskNumber $disk.Number -PartitionNumber $partition.PartitionNumber
        }
        $candidate = "$($partition.DriveLetter):\"
        $bcd = Join-Path $candidate 'Boot\BCD'
        if (Test-Path $bcd) {
            & bcdedit.exe /store $bcd /enum all
            if ($LASTEXITCODE -ne 0) { throw 'Cannot inspect guest boot configuration' }
        }
        if (Test-Path (Join-Path $candidate 'Windows\System32\kernel32.dll')) { $osRoot = $candidate }
    }
    if (-not $osRoot) { throw 'No guest Windows installation found' }
    & reg.exe load "HKLM\$hiveName" (Join-Path $osRoot 'Windows\System32\config\SYSTEM')
    if ($LASTEXITCODE -ne 0) { throw 'Cannot mount guest SYSTEM hive for inspection' }
    $hiveLoaded = $true
    $base = "Registry::HKEY_LOCAL_MACHINE\$hiveName"
    $current = (Get-ItemProperty "$base\Select").Current
    $control = '{0}\ControlSet{1:D3}' -f $base, $current
    foreach ($driver in @('storahci', 'pciide', 'intelide', 'storvsc', 'vmbus', 'disk')) {
        Write-Host "Guest boot driver: $driver"
        Get-ItemProperty "$control\Services\$driver" -ErrorAction SilentlyContinue | Select-Object Start, Type, Group, ErrorControl | Format-List
        Get-ItemProperty "$control\Services\$driver\StartOverride" -ErrorAction SilentlyContinue | Select-Object -Property '0', '1', '2' | Format-List
    }
    Get-ItemProperty "$base\Setup" | Select-Object CmdLine, OOBEInProgress, SystemSetupInProgress, SystemSetupType, SetupPhase | Format-List
    Get-ItemProperty "$base\Setup\Status\SysprepStatus" | Select-Object CleanupState, GeneralizationState | Format-List
    Get-WindowsOptionalFeature -Path $osRoot -FeatureName Microsoft-Hyper-V | Select-Object FeatureName, State | Format-List
} finally {
    if ($hiveLoaded) {
        [GC]::Collect()
        [GC]::WaitForPendingFinalizers()
        & reg.exe unload "HKLM\$hiveName"
    }
    if ($mounted) { Dismount-DiskImage -ImagePath $image }
    Stop-Transcript
}
